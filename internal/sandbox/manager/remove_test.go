package manager

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/internal/proctest"
	"github.com/ProdMask/dbbox/internal/sandbox/snapshot"
	"github.com/ProdMask/dbbox/internal/sandbox/supervisor"
)

// upStopped creates a sandbox and stops it.
func upStopped(t *testing.T, h *testHarness, name string) sandbox.Instance {
	t.Helper()
	res, err := h.mgr.Up(context.Background(), UpOptions{Name: name})
	if err != nil {
		t.Fatalf("Up %s: %v", name, err)
	}
	if _, err := h.mgr.Down(context.Background(), DownOptions{Name: name}); err != nil {
		t.Fatalf("Down %s: %v", name, err)
	}
	return res.Instance
}

func assertExists(t *testing.T, path string, want bool) {
	t.Helper()
	if _, err := os.Lstat(path); (err == nil) != want {
		t.Errorf("exists(%s) = %v, want %v (%v)", path, err == nil, want, err)
	}
}

func registeredNames(t *testing.T, h *testHarness) map[string]string {
	t.Helper()
	reg, err := sandbox.ReadNamesRegistry(h.mgr.Layout.NamesPath())
	if err != nil {
		t.Fatal(err)
	}
	return reg.Names
}

// The recorded state can be wrong. A server that still uses the data folder
// keeps it from being deleted, whatever the command and its flags.
func TestNothingDeletesTheFolderOfALiveServer(t *testing.T) {
	ctx := context.Background()
	for name, remove := range map[string]func(*testHarness) error{
		"rm":         func(h *testHarness) error { return h.mgr.Remove(ctx, "shop", false) },
		"rm --force": func(h *testHarness) error { return h.mgr.Remove(ctx, "shop", true) },
		"down --rm": func(h *testHarness) error {
			_, err := h.mgr.Down(ctx, DownOptions{Name: "shop", Remove: true})
			return err
		},
		"up --recreate": func(h *testHarness) error {
			_, err := h.mgr.Up(ctx, UpOptions{Name: "shop", Recreate: true, Force: true})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newTestHarness(t, nil)
			inst := upStopped(t, h, "shop")
			server := proctest.StartServer(t, h.mgr.Layout.DataDir(inst.ID))

			if err := remove(h); err == nil {
				t.Error("the command did not refuse")
			}
			assertExists(t, filepath.Join(h.mgr.Layout.DataDir(inst.ID), "mysql.ibd"), true)
			assertExists(t, h.mgr.Layout.InstanceJSONPath(inst.ID), true)
			if registeredNames(t, h)["shop"] != inst.ID {
				t.Error("the name was removed")
			}

			proctest.StopServer(server)
			if err := remove(h); err != nil {
				t.Errorf("after the server has ended: %v", err)
			}
			assertExists(t, h.mgr.Layout.InstanceDir(inst.ID), false)
		})
	}
}

// A copy of a sandbox folder still has the id of the original in instance.json.
func TestCopiedFolderNeverHitsTheOriginal(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()
	shop := upStopped(t, h, "shop")

	const copyID = "bcde2345"
	if err := os.CopyFS(h.mgr.Layout.InstanceDir(copyID), os.DirFS(h.mgr.Layout.InstanceDir(shop.ID))); err != nil {
		t.Fatal(err)
	}
	names := registeredNames(t, h)
	names["shop-copy"] = copyID
	if err := sandbox.WriteNamesRegistry(h.mgr.Layout.NamesPath(), sandbox.NamesRegistry{Names: names}); err != nil {
		t.Fatal(err)
	}

	for name, run := range map[string]func() error{
		"rm":         func() error { return h.mgr.Remove(ctx, "shop-copy", false) },
		"rm --force": func() error { return h.mgr.Remove(ctx, "shop-copy", true) },
		"down --rm":  func() error { _, err := h.mgr.Down(ctx, DownOptions{Name: "shop-copy", Remove: true}); return err },
		"up --recreate": func() error {
			_, err := h.mgr.Up(ctx, UpOptions{Name: "shop-copy", Recreate: true, Force: true})
			return err
		},
	} {
		err := run()
		if err == nil || !strings.Contains(err.Error(), copyID) {
			t.Errorf("%s: want an error that names the folder %s, got %v", name, copyID, err)
		}
	}
	assertExists(t, filepath.Join(h.mgr.Layout.DataDir(shop.ID), "mysql.ibd"), true)
	assertExists(t, filepath.Join(h.mgr.Layout.DataDir(copyID), "mysql.ibd"), true)
	if got := registeredNames(t, h); got["shop"] != shop.ID {
		t.Errorf("names = %v, the original lost its name", got)
	}
}

func TestDamagedSandboxIsListedAndRemovable(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		file   string
		remove bool // delete the file instead of emptying it
	}{
		{file: "instance.json"},
		{file: "instance.json", remove: true},
		{file: "runtime.json"},
		{file: "restore.intent.json"},
		{file: filepath.Join("snapshots", "s1", "snapshot.json")},
		{file: filepath.Join("snapshots", "s1", "snapshot.json"), remove: true},
	} {
		name := tc.file
		if tc.remove {
			name += " missing"
		}
		t.Run(name, func(t *testing.T) {
			h := newTestHarness(t, nil)
			bad, good := upStopped(t, h, "bad"), upStopped(t, h, "good")
			if _, err := h.mgr.SnapSave(ctx, "bad", snapshot.SaveOptions{Name: "s1"}); err != nil {
				t.Fatal(err)
			}
			h.mgr.Supervisor = &supervisor.Manager{Layout: h.mgr.Layout, Hooks: h.mgr.Hooks}

			path := filepath.Join(h.mgr.Layout.InstanceDir(bad.ID), tc.file)
			if tc.remove {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}

			list, err := h.mgr.List(ctx)
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			if len(list) != 2 || list[0].Instance.Name != "bad" || list[1].Instance.Name != "good" {
				t.Fatalf("List = %+v, want bad and good", list)
			}
			// Commands get over a damaged runtime.json, and ls doesn't read the journal.
			wantProblem, wantState := true, sandbox.StateStopped
			switch tc.file {
			case "runtime.json":
				wantProblem, wantState = false, sandbox.StateCrashed
			case "restore.intent.json":
				wantProblem = false
			}
			if (list[0].Problem != "") != wantProblem || list[1].Problem != "" {
				t.Errorf("problems: bad %q, good %q", list[0].Problem, list[1].Problem)
			}
			if list[0].RuntimeState.State != wantState {
				t.Errorf("state of the damaged sandbox = %q, want %q", list[0].RuntimeState.State, wantState)
			}

			if err := h.mgr.Remove(ctx, "bad", true); err != nil {
				t.Fatalf("rm --force: %v", err)
			}
			assertExists(t, h.mgr.Layout.InstanceDir(bad.ID), false)
			assertExists(t, h.mgr.Layout.InstanceJSONPath(good.ID), true)
			if got := registeredNames(t, h); len(got) != 1 || got["good"] != good.ID {
				t.Errorf("names after rm = %v, want only good", got)
			}
		})
	}
}

// When one file can't be deleted, nothing is.
func TestRemoveIsAllOrNothing(t *testing.T) {
	h := newTestHarness(t, nil)
	inst := upStopped(t, h, "shop")
	table := filepath.Join(h.mgr.Layout.DataDir(inst.ID), "mysql.ibd")

	var unblock func()
	if runtime.GOOS == "windows" {
		f, err := os.Open(table)
		if err != nil {
			t.Fatal(err)
		}
		unblock = func() { _ = f.Close() }
	} else {
		if os.Geteuid() == 0 {
			t.Skip("root may delete everything")
		}
		parent := filepath.Dir(h.mgr.Layout.InstanceDir(inst.ID))
		if err := os.Chmod(parent, 0o500); err != nil {
			t.Fatal(err)
		}
		unblock = func() { _ = os.Chmod(parent, 0o700) }
	}
	t.Cleanup(unblock)

	err := h.mgr.Remove(context.Background(), "shop", false)
	if err == nil {
		t.Fatal("Remove succeeded although the folder could not be deleted")
	}
	if !strings.Contains(err.Error(), "nothing was deleted") {
		t.Errorf("message must say that nothing was deleted: %v", err)
	}
	for _, path := range []string{
		table,
		h.mgr.Layout.InstanceJSONPath(inst.ID),
		h.mgr.Layout.CredentialsPath(inst.ID),
		filepath.Join(h.mgr.Layout.DataDir(inst.ID), "ibdata1"),
	} {
		assertExists(t, path, true)
	}
	if list, lerr := h.mgr.List(context.Background()); lerr != nil || len(list) != 1 {
		t.Errorf("List = %v, %v, want the sandbox", list, lerr)
	}

	unblock()
	if err := h.mgr.Remove(context.Background(), "shop", false); err != nil {
		t.Fatalf("second Remove: %v", err)
	}
	assertExists(t, h.mgr.Layout.InstanceDir(inst.ID), false)
}

// A command that waits for the lock of a sandbox must not bring its folder back.
func TestLockDoesNotRecreateTheFolder(t *testing.T) {
	h := newTestHarness(t, nil)
	inst := upStopped(t, h, "shop")
	if err := h.mgr.Remove(context.Background(), "shop", false); err != nil {
		t.Fatal(err)
	}

	lock, ok, err := flock.TryAcquire(h.mgr.Layout.InstanceLockPath(inst.ID))
	if err != nil || !ok {
		t.Fatalf("lock of a removed sandbox: ok=%v err=%v", ok, err)
	}
	_ = lock.Release()
	if _, err := h.mgr.Snapshotter.Save(context.Background(), inst, snapshot.SaveOptions{Name: "late"}); err == nil {
		t.Error("snap save of a removed sandbox succeeded")
	}
	if err := h.mgr.Snapshotter.Remove(context.Background(), inst, "late"); err == nil {
		t.Error("snap rm of a removed sandbox succeeded")
	}
	assertExists(t, h.mgr.Layout.InstanceDir(inst.ID), false)
}

func TestDamagedPortsRegistryIsRebuilt(t *testing.T) {
	h := newTestHarness(t, nil)
	inst := upStopped(t, h, "shop")
	damage := func() {
		if err := os.WriteFile(h.mgr.Layout.PortsPath(), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	damage()
	if _, err := h.mgr.Prune(context.Background(), PruneOptions{}); err != nil {
		t.Fatalf("Prune with a damaged ports.json: %v", err)
	}
	if _, err := sandbox.ReadPortsRegistry(h.mgr.Layout.PortsPath()); err != nil {
		t.Errorf("ports.json is still damaged: %v", err)
	}

	damage()
	if err := h.mgr.Remove(context.Background(), "shop", false); err != nil {
		t.Fatalf("Remove with a damaged ports.json: %v", err)
	}
	assertExists(t, h.mgr.Layout.InstanceDir(inst.ID), false)
}

// "up" finds a registered name without instance.json while another "up" is
// still creating that sandbox. Whether it is finished must be decided under its
// lock, or the finished sandbox loses its name.
func TestNameOfASandboxInCreationIsNotDangling(t *testing.T) {
	h := newTestHarness(t, nil)
	layout := h.mgr.Layout
	const id = "newborn2"
	lock, ok, err := flock.TryAcquire(layout.InstanceLockPath(id))
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if isDangling(layout, id) {
		t.Error("dangling while it is being created")
	}
	if err := sandbox.WriteInstance(layout.InstanceJSONPath(id), sandbox.Instance{ID: id, Name: "shop"}); err == nil {
		t.Fatal("the folder must not exist yet")
	}
	if err := os.MkdirAll(layout.InstanceDir(id), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.WriteInstance(layout.InstanceJSONPath(id), sandbox.Instance{ID: id, Name: "shop"}); err != nil {
		t.Fatal(err)
	}
	_ = lock.Release()
	if isDangling(layout, id) {
		t.Error("dangling although it is finished")
	}
	if !isDangling(layout, "gone2222") || !isDangling(layout, "../../x") {
		t.Error("an ID without an instance is not dangling")
	}
}
