package manager

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/internal/waiting"
	"github.com/ProdMask/dbbox/internal/sandbox/snapshot"
	"github.com/ProdMask/dbbox/internal/sandbox/supervisor"
)

// The socket file is there, but nobody listens on it. The server answers on its port.
func TestShutdownFallsBackToTCP(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "dead.sock")
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &fakeSQLServer{}
	id, cleanup := registerFakeSQLDriver(srv)
	defer cleanup()
	hooks := &EngineDaemonHooks{OpenSQLFn: func(_, dsn string) (*sql.DB, error) {
		if strings.Contains(dsn, "@unix(") {
			return sql.Open(fakeSQLDrvName, "gone")
		}
		return sql.Open(fakeSQLDrvName, id)
	}}
	inst := sandbox.Instance{ID: "abcd1234", Engine: "mysql"}
	if err := hooks.QuiesceAndShutdown(context.Background(), inst, 23100, socket, sandbox.Credentials{}, true); err != nil {
		t.Fatalf("QuiesceAndShutdown: %v", err)
	}
	if !slices.Equal(srv.execLog, []string{"SHUTDOWN"}) {
		t.Errorf("sent %q, want one SHUTDOWN", srv.execLog)
	}
	id = "gone"
	if err := hooks.QuiesceAndShutdown(context.Background(), inst, 23100, socket, sandbox.Credentials{}, true); err == nil {
		t.Error("no error although nothing was sent")
	}
}

// setStopping makes the state of a sandbox say that its server has been asked to
// stop and still runs.
func (h *testHarness) setStopping(id string) {
	h.sup.mu.Lock()
	defer h.sup.mu.Unlock()
	rt := h.sup.states[id]
	now := h.now
	rt.State, rt.StopRequestedAt = sandbox.StateRunning, &now
	h.sup.states[id] = rt
}

// "down" has given up waiting, the server is still on its way down.
func TestUpWaitsForAServerThatIsStopping(t *testing.T) {
	h := newTestHarness(t, nil)
	res, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	h.setStopping(res.Instance.ID)

	res, err = h.mgr.Up(context.Background(), UpOptions{Name: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Action == UpAttached {
		t.Error("attached to a server that is going away")
	}
	if h.sup.stopCalls != 1 || h.sup.startCalls != 2 {
		t.Errorf("stops = %d, starts = %d, want the end of the old server and a new one", h.sup.stopCalls, h.sup.startCalls)
	}
	if opts := h.sup.stopOpts[0]; opts.Force || opts.Discard || opts.Timeout < 5*time.Minute {
		t.Errorf("up waits with %+v, it must neither kill nor give up soon", opts)
	}

	h.setStopping(res.Instance.ID)
	h.sup.stopErr = sandbox.NewExitError(sandbox.ExitRuntime, "too slow", sandbox.ErrStillStopping)
	if _, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop"}); !errors.Is(err, sandbox.ErrStillStopping) {
		t.Errorf("Up = %v, want %v", err, sandbox.ErrStillStopping)
	}
}

func TestHowTheCommandsStop(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)
	if _, err := h.mgr.Up(ctx, UpOptions{Name: "shop"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.mgr.SnapSave(ctx, "shop", snapshot.SaveOptions{Name: "v1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.mgr.SnapRestore(ctx, "shop", snapshot.RestoreOptions{Name: "v1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.mgr.Down(ctx, DownOptions{Name: "shop", Timeout: 90 * time.Second, Force: true}); err != nil {
		t.Fatal(err)
	}
	for i, opts := range h.sup.stopOpts[:2] {
		if opts.Timeout != 10*time.Minute || opts.Force || opts.Fast != (i == 1) {
			t.Errorf("snapshot command %d stops with %+v", i, opts)
		}
	}
	if opts := h.sup.stopOpts[2]; opts.Timeout != 90*time.Second || !opts.Force || !opts.Fast {
		t.Errorf("down stops with %+v", opts)
	}
}

// Whoever waits is told for what, but only on the writer meant for that.
func TestCommandsSayWhatTheyWaitFor(t *testing.T) {
	defer func(d time.Duration) { waiting.Interval = d }(waiting.Interval)
	ctx := context.Background()
	for name, run := range map[string]func(*Manager) error{
		"down": func(m *Manager) error { _, err := m.Down(ctx, DownOptions{Name: "shop"}); return err },
		"snap save": func(m *Manager) error {
			_, err := m.SnapSave(ctx, "shop", snapshot.SaveOptions{Name: "v2"})
			return err
		},
		"snap restore": func(m *Manager) error {
			_, err := m.SnapRestore(ctx, "shop", snapshot.RestoreOptions{Name: "v1"})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newTestHarness(t, nil)
			waiting.Interval = time.Hour
			inst := upStopped(t, h, "shop")
			if _, err := h.mgr.SnapSave(ctx, "shop", snapshot.SaveOptions{Name: "v1"}); err != nil {
				t.Fatal(err)
			}
			if got := h.progress.String(); got != "" {
				t.Errorf("without waiting: %q", got)
			}
			waiting.Interval = 50 * time.Millisecond
			lock, err := flock.Acquire(ctx, h.mgr.Layout.InstanceLockPath(inst.ID))
			if err != nil {
				t.Fatal(err)
			}
			h.progress.then("waiting for", func() { _ = lock.Release() })
			if err := run(h.mgr); err != nil {
				t.Fatal(err)
			}
			if got := h.progress.String(); !strings.Contains(got, `sandbox "shop"`) || !strings.Contains(got, "waiting for") {
				t.Errorf("progress = %q", got)
			}
		})
	}
}

// "up --ram" waits for the lock to store the setting while "down" stops the server.
func TestUpNeverAttachesToAServerThatHasStoppedMeanwhile(t *testing.T) {
	for _, tc := range []struct {
		name       string
		end        func(h *testHarness, id string)
		wantStarts int
	}{
		{"stopped", func(h *testHarness, id string) {
			_ = h.sup.Stop(context.Background(), sandbox.Instance{ID: id}, supervisor.StopOpts{})
		}, 2},
		{"still stopping", func(h *testHarness, id string) { h.setStopping(id) }, 2},
		{"still running", func(*testHarness, string) {}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t, nil)
			ctx := context.Background()
			first, err := h.mgr.Up(ctx, UpOptions{Name: "shop"})
			if err != nil {
				t.Fatal(err)
			}
			id := first.Instance.ID
			lock, err := flock.Acquire(ctx, h.mgr.Layout.InstanceLockPath(id))
			if err != nil {
				t.Fatal(err)
			}
			time.AfterFunc(300*time.Millisecond, func() {
				tc.end(h, id)
				_ = lock.Release()
			})
			res, err := h.mgr.Up(ctx, UpOptions{Name: "shop", RAM: "128M"})
			if err != nil {
				t.Fatal(err)
			}
			if res.Action == UpAttached != (tc.wantStarts == 1) || h.sup.startCalls != tc.wantStarts {
				t.Errorf("attached = %v after %d starts, want %d starts", res.Action, h.sup.startCalls, tc.wantStarts)
			}
			if res.Instance.RAM != "128M" {
				t.Errorf("RAM = %s, the setting is lost", res.Instance.RAM)
			}
		})
	}
}

// The program that uses the sandbox can't connect any more, and nothing else says why.
func TestSnapshotCommandReportsAChangedPort(t *testing.T) {
	h, ctx := newTestHarness(t, nil), context.Background()
	if _, err := h.mgr.Up(ctx, UpOptions{Name: "shop", Engine: "mysql@8.4"}); err != nil {
		t.Fatal(err)
	}
	var told []string
	h.mgr.Warn = func(msg string) { told = append(told, msg) }
	h.sup.portFallback = "another port"
	_, save := h.mgr.SnapSave(ctx, "shop", snapshot.SaveOptions{Name: "s"})
	_, restore := h.mgr.SnapRestore(ctx, "shop", snapshot.RestoreOptions{Name: "s"})
	if save != nil || restore != nil || len(told) != 2 || told[0] != "another port" || told[1] != "another port" {
		t.Errorf("save: %v, restore: %v, warnings: %q", save, restore, told)
	}
}
