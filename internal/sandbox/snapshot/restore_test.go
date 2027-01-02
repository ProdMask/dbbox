package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
)

// blockDelete keeps the folder "app" in dir from being deleted.
func blockDelete(t *testing.T, dir string) (unblock func()) {
	t.Helper()
	app := filepath.Join(dir, "app")
	if runtime.GOOS == "windows" {
		f, err := os.Open(filepath.Join(app, "orders.ibd"))
		if err != nil {
			t.Fatal(err)
		}
		unblock = func() { _ = f.Close() }
	} else {
		if os.Geteuid() == 0 {
			t.Skip("root may delete everything")
		}
		if err := os.Chmod(app, 0o500); err != nil {
			t.Fatal(err)
		}
		unblock = func() { _ = os.Chmod(app, 0o700) }
	}
	t.Cleanup(unblock)
	return unblock
}

// blockWrite keeps the file path from being replaced, as a full disk does.
func blockWrite(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return
	}
	if os.Geteuid() == 0 {
		t.Skip("root can write everywhere")
	}
	if err := os.Chmod(filepath.Dir(path), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(path), 0o700) })
}

func onlyMatch(t *testing.T, pattern string) string {
	t.Helper()
	found, err := filepath.Glob(pattern)
	if err != nil || len(found) != 1 {
		t.Fatalf("%s = %v, %v, want one", pattern, found, err)
	}
	return found[0]
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// Once the data folders are swapped the restore has worked. Old data that can't
// be deleted is no reason to report a failure or to leave the server stopped.
func TestRestoreWarnsWhenTheOldDataStays(t *testing.T) {
	ctx := context.Background()
	layout, inst, instDir := setupTestInstance(t)
	setRunning(t, layout, inst)
	restarts := 0
	var warnings []string
	mgr := &Manager{
		Layout: layout,
		Warn:   func(msg string) { warnings = append(warnings, msg) },
		Stop:   func(context.Context, sandbox.Instance, bool) error { return nil },
		Restart: func(context.Context, sandbox.Instance, int) (sandbox.RuntimeState, error) {
			restarts++
			return sandbox.RuntimeState{State: sandbox.StateRunning}, nil
		},
	}
	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "clean"}); err != nil {
		t.Fatal(err)
	}
	setRunning(t, layout, inst)
	restarts = 0
	var unblock func()
	mgr.TestHookAfterStep5b = func() error {
		unblock = blockDelete(t, onlyMatch(t, filepath.Join(instDir, "data.prev-*")))
		return nil
	}

	res, err := mgr.Restore(ctx, inst, RestoreOptions{Name: "clean"})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if restarts != 1 || !res.Restarted {
		t.Errorf("restarts = %d, want 1", restarts)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "prune") {
		t.Errorf("warnings = %q, want one that names prune", warnings)
	}
	if exists(layout.RestoreIntentPath(inst.ID)) {
		t.Error("the journal of a finished restore is still there")
	}
	unblock()
}

// Without data.next-* the journal reads like that of a finished restore, and the
// old data would get the label of the snapshot. So the journal goes first.
func TestJournalGoesBeforeTheUnusedCopy(t *testing.T) {
	const prev, next = "data.prev-0123456789ab", "data.next-0123456789ab"
	for name, interrupted := range map[string]func(t *testing.T, dataDir, instDir string){
		"before the first rename": func(*testing.T, string, string) {},
		"between the renames": func(t *testing.T, dataDir, instDir string) {
			if err := os.Rename(dataDir, filepath.Join(instDir, prev)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			layout, inst, instDir := setupTestInstance(t)
			inst.Provenance = "checked"
			if err := sandbox.WriteInstance(layout.InstanceJSONPath(inst.ID), inst); err != nil {
				t.Fatal(err)
			}
			nextDir := filepath.Join(instDir, next)
			if err := os.CopyFS(nextDir, os.DirFS(layout.DataDir(inst.ID))); err != nil {
				t.Fatal(err)
			}
			if err := sandbox.WriteRestoreIntent(layout.RestoreIntentPath(inst.ID), sandbox.RestoreIntent{
				SnapshotName: "clean", PrevDir: prev, NextDir: next, Provenance: "masked",
			}); err != nil {
				t.Fatal(err)
			}
			interrupted(t, layout.DataDir(inst.ID), instDir)
			unblock := blockDelete(t, nextDir)

			if err := ReconcileRestoreIntent(instDir); err != nil {
				t.Errorf("reconcile with a copy that can't be deleted: %v", err)
			}
			if !exists(nextDir) {
				t.Fatal("the test did not keep data.next-* from being deleted")
			}
			if exists(layout.RestoreIntentPath(inst.ID)) {
				t.Error("the journal is still there")
			}
			unblock()
			_ = os.RemoveAll(nextDir)
			if err := ReconcileRestoreIntent(instDir); err != nil {
				t.Fatal(err)
			}
			got, err := sandbox.ReadInstance(layout.InstanceJSONPath(inst.ID))
			if err != nil || got.Provenance != "checked" || got.ActiveSnapshot != "" {
				t.Errorf("instance = %q %q, %v, want the label of the old data", got.Provenance, got.ActiveSnapshot, err)
			}
			if !exists(filepath.Join(layout.DataDir(inst.ID), "ibdata1")) {
				t.Error("the old data is gone")
			}
		})
	}
}

// What is copied must be on the disk before anything gets its name or is deleted.
func TestCopiesAreFlushedFirst(t *testing.T) {
	ctx := context.Background()
	layout, inst, instDir := setupTestInstance(t)
	mgr := &Manager{Layout: layout}
	snapsDir := layout.SnapshotsDir(inst.ID)

	var unflushed []string
	origClone, origSync := cloneDir, syncDir
	t.Cleanup(func() { cloneDir, syncDir = origClone, origSync })
	cloneDir = func(ctx context.Context, src, dst string) (CloneStats, error) {
		if !syncRequested(ctx) {
			unflushed = append(unflushed, filepath.Base(dst))
		}
		return origClone(ctx, src, dst)
	}
	// What the folder held each time it was flushed.
	seen := map[string][]string{}
	syncDir = func(dir string) {
		origSync(dir)
		entries, _ := os.ReadDir(dir)
		names := ""
		for _, e := range entries {
			names += e.Name() + " "
		}
		seen[dir] = append(seen[dir], names)
	}
	flushedWith := func(dir string, parts ...string) bool {
		for _, names := range seen[dir] {
			all := true
			for _, part := range parts {
				all = all && strings.Contains(" "+names, part)
			}
			if all {
				return true
			}
		}
		return false
	}

	for range 2 {
		if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "clean", Force: true}); err != nil {
			t.Fatal(err)
		}
	}
	if !flushedWith(snapsDir, " .tmp-") {
		t.Errorf("snapshots/ was not flushed before the new snapshot got its name: %q", seen[snapsDir])
	}
	if !flushedWith(snapsDir, " clean ", ".old-") && !flushedWith(snapsDir, " clean ", ".del-") {
		t.Errorf("snapshots/ was not flushed before the replaced snapshot was deleted: %q", seen[snapsDir])
	}

	if _, err := mgr.Restore(ctx, inst, RestoreOptions{Name: "clean"}); err != nil {
		t.Fatal(err)
	}
	if !flushedWith(instDir, " data ", " data.prev-") {
		t.Errorf("the instance folder was not flushed before the old data was deleted: %q", seen[instDir])
	}
	if len(unflushed) > 0 {
		t.Errorf("copied without a flush: %v", unflushed)
	}
}

func setRunning(t *testing.T, layout sandbox.Layout, inst sandbox.Instance) {
	t.Helper()
	if err := sandbox.WriteRuntimeState(layout.RuntimeJSONPath(inst.ID), sandbox.RuntimeState{
		State: sandbox.StateRunning, Host: "127.0.0.1", Port: 23142, DBPID: os.Getpid(), DBStartID: selfStartID(t),
	}); err != nil {
		t.Fatal(err)
	}
}

// The user's application is connected to the sandbox. A snapshot command that
// fails must not leave it stopped, and says in which state it is.
func TestFailedSnapshotCommandStartsTheServerAgain(t *testing.T) {
	commands := map[string]func(context.Context, *Manager, sandbox.Instance) error{
		"save": func(ctx context.Context, m *Manager, inst sandbox.Instance) error {
			_, err := m.Save(ctx, inst, SaveOptions{Name: "new"})
			return err
		},
		"restore": func(ctx context.Context, m *Manager, inst sandbox.Instance) error {
			_, err := m.Restore(ctx, inst, RestoreOptions{Name: "clean"})
			return err
		},
	}
	notStopped := errors.New("nobody answers")
	for _, tc := range []struct {
		name        string
		fullDisk    bool // then nothing could start the server again
		cancel      bool // Ctrl+C while the server stops
		stopErr     error
		stopping    bool
		restartErr  error
		wantRestart int
		wantText    string
	}{
		{name: "full disk", fullDisk: true, wantText: `sandbox "shop" still runs`},
		{name: "interrupted", cancel: true, wantRestart: 1, wantText: `sandbox "shop" was started again`},
		{name: "restart fails", cancel: true, restartErr: errors.New("no port left"), wantRestart: 1, wantText: `sandbox "shop" is stopped`},
		{name: "server refuses to stop", stopErr: notStopped, wantText: `sandbox "shop" still runs`},
		{name: "server needs too long", stopErr: fmt.Errorf("%w after 10m", sandbox.ErrStillStopping), stopping: true, wantText: `sandbox "shop" is still shutting down`},
	} {
		for command, run := range commands {
			t.Run(command+" "+tc.name, func(t *testing.T) {
				layout, inst, _ := setupTestInstance(t)
				if _, err := (&Manager{Layout: layout}).Save(context.Background(), inst, SaveOptions{Name: "clean"}); err != nil {
					t.Fatal(err)
				}
				writeOrders(t, layout.DataDir(inst.ID), "live")
				setRunning(t, layout, inst)
				if tc.fullDisk {
					blockWrite(t, layout.RuntimeJSONPath(inst.ID))
				}

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				restarts := 0
				mgr := &Manager{
					Layout: layout,
					Stop: func(stopCtx context.Context, inst sandbox.Instance, _ bool) error {
						if tc.fullDisk {
							t.Error("the server was stopped")
						}
						if tc.cancel {
							cancel()
						}
						if stopCtx.Err() != nil {
							t.Error("the stop was interrupted: nobody waits for the server's exit now")
						}
						if tc.stopping {
							rt, err := sandbox.ReadRuntimeState(layout.RuntimeJSONPath(inst.ID))
							if err != nil {
								t.Fatal(err)
							}
							now := time.Now()
							rt.StopRequestedAt = &now
							if err := sandbox.WriteRuntimeState(layout.RuntimeJSONPath(inst.ID), rt); err != nil {
								t.Fatal(err)
							}
						}
						return tc.stopErr
					},
					Restart: func(rctx context.Context, inst sandbox.Instance, port int) (sandbox.RuntimeState, error) {
						restarts++
						lock, ok, err := flock.TryAcquire(layout.InstanceLockPath(inst.ID))
						if err != nil || !ok {
							t.Errorf("the lock is still held during the restart: %v", err)
						}
						_ = lock.Release()
						if rctx.Err() != nil {
							t.Error("the restart got a cancelled context")
						}
						if port != 23142 {
							t.Errorf("restart on port %d, want the one from before", port)
						}
						return sandbox.RuntimeState{State: sandbox.StateRunning}, tc.restartErr
					},
				}

				err := run(ctx, mgr, inst)
				if err == nil {
					t.Fatal("no error")
				}
				if !strings.Contains(err.Error(), tc.wantText) {
					t.Errorf("message %q does not say %q", err, tc.wantText)
				}
				if tc.cancel && !errors.Is(err, context.Canceled) {
					t.Errorf("the cause is lost: %v", err)
				}
				if restarts != tc.wantRestart {
					t.Errorf("restarts = %d, want %d", restarts, tc.wantRestart)
				}
				if got := readOrders(t, layout.DataDir(inst.ID)); got != "live" {
					t.Errorf("live data = %q", got)
				}
			})
		}
	}
}

// Half of a dump must not become a snapshot that looks complete.
func TestSaveRefusesAnUnfinishedLoad(t *testing.T) {
	layout, inst, _ := setupTestInstance(t)
	inst.LoadState = sandbox.LoadStateLoading
	if err := sandbox.WriteInstance(layout.InstanceJSONPath(inst.ID), inst); err != nil {
		t.Fatal(err)
	}
	setRunning(t, layout, inst)
	mgr := &Manager{Layout: layout, Stop: func(context.Context, sandbox.Instance, bool) error {
		t.Error("the server was stopped in the middle of the load")
		return nil
	}}
	if _, err := mgr.Save(context.Background(), inst, SaveOptions{Name: "half"}); err == nil {
		t.Error("Save succeeded")
	}
}

// After the exchange of the folders the data is that of the snapshot, whatever fails
// then. Nobody must go on working in the belief that his data of today is there.
func TestRestoreThatFailsAfterTheExchange(t *testing.T) {
	full := errors.New("no space left on device")
	for _, tc := range []struct {
		name         string
		running      bool
		before       bool // the failure comes before the exchange
		want, notNow string
	}{
		{"running", true, false, `snapshot "s" was restored, but`, "was not restored"},
		{"stopped", false, false, `snapshot "s" was restored, but`, "was not restored"},
		{"running, earlier failure", true, true, `snapshot "s" was not restored`, "was restored"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			layout, inst, instDir := setupTestInstance(t)
			file := filepath.Join(layout.DataDir(inst.ID), "t.ibd")
			put := func(text string) {
				if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			put("saved")
			state := sandbox.RuntimeState{State: sandbox.StateStopped, Port: 1}
			if tc.running {
				state.State = sandbox.StateRunning
			}
			m := &Manager{
				Layout: layout,
				Status: func(context.Context, sandbox.Instance) (sandbox.RuntimeState, error) { return state, nil },
				Stop: func(context.Context, sandbox.Instance, bool) error {
					state.State = sandbox.StateStopped
					return nil
				},
				Restart: func(context.Context, sandbox.Instance, int) (sandbox.RuntimeState, error) {
					state.State = sandbox.StateRunning
					return state, ReconcileRestoreIntent(instDir) // as the supervisor does before the server starts
				},
			}
			if _, err := m.Save(ctx, inst, SaveOptions{Name: "s"}); err != nil {
				t.Fatal(err)
			}
			put("work of today")
			fail := func() error { return full }
			if tc.before {
				m.TestHookAfterStep5a = fail
			} else {
				m.TestHookAfterStep5b = fail
			}
			_, err := m.Restore(ctx, inst, RestoreOptions{Name: "s"})
			if !errors.Is(err, full) || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), tc.notNow) {
				t.Errorf("Restore = %v, want %q", err, tc.want)
			}
			if tc.running != strings.Contains(err.Error(), "was started again") {
				t.Errorf("Restore = %v", err)
			}
			if err := ReconcileRestoreIntent(instDir); err != nil {
				t.Fatal(err)
			}
			want := "saved"
			if tc.before {
				want = "work of today"
			}
			if got, err := os.ReadFile(file); string(got) != want {
				t.Errorf("the data is %q, %v, want %q", got, err, want)
			}
		})
	}
}
