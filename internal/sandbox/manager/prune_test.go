package manager

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/internal/proctest"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
	"github.com/ProdMask/dbbox/internal/sandbox/snapshot"
)

const testDay = 24 * time.Hour

// writeInstance creates the folder of an instance the way a killed command
// leaves it. rt may be nil.
func writeInstance(t *testing.T, h *testHarness, inst sandbox.Instance, rt *sandbox.RuntimeState, age time.Duration) string {
	t.Helper()
	dir := h.mgr.Layout.InstanceDir(inst.ID)
	if err := os.CopyFS(h.mgr.Layout.DataDir(inst.ID), os.DirFS(h.tplDir)); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.WriteInstance(h.mgr.Layout.InstanceJSONPath(inst.ID), inst); err != nil {
		t.Fatal(err)
	}
	if rt != nil {
		if err := sandbox.WriteRuntimeState(h.mgr.Layout.RuntimeJSONPath(inst.ID), *rt); err != nil {
			t.Fatal(err)
		}
	}
	setAge(t, h, dir, age)
	return dir
}

func setAge(t *testing.T, h *testHarness, path string, age time.Duration) {
	t.Helper()
	if err := os.Chtimes(path, h.now.Add(-age), h.now.Add(-age)); err != nil {
		t.Fatal(err)
	}
}

// ageSandbox makes a stopped sandbox look as if it was last used age ago.
func ageSandbox(t *testing.T, h *testHarness, id string, age time.Duration) {
	t.Helper()
	inst, err := sandbox.ReadInstance(h.mgr.Layout.InstanceJSONPath(id))
	if err != nil {
		t.Fatal(err)
	}
	inst.CreatedAt, inst.UpdatedAt = h.now.Add(-age), h.now.Add(-age)
	if err := sandbox.WriteInstance(h.mgr.Layout.InstanceJSONPath(id), inst); err != nil {
		t.Fatal(err)
	}
	rt, err := sandbox.ReadRuntimeState(h.mgr.Layout.RuntimeJSONPath(id))
	if err != nil {
		t.Fatal(err)
	}
	rt.StartedAt, rt.StoppedAt = h.now.Add(-age), h.now.Add(-age)
	if err := sandbox.WriteRuntimeState(h.mgr.Layout.RuntimeJSONPath(id), rt); err != nil {
		t.Fatal(err)
	}
	h.sup.mu.Lock()
	h.sup.states = map[string]sandbox.RuntimeState{}
	h.sup.mu.Unlock()
}

func TestPruneRemovesDeadEphemeralSandboxes(t *testing.T) {
	h := newTestHarness(t, nil)
	self, err := procinfo.Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	dead := &sandbox.RuntimeState{State: sandbox.StateCrashed, DBPID: 99999991, DBStartID: "1", SupervisorPID: 99999992, SupervisorStartID: "1"}
	busy := &sandbox.RuntimeState{State: sandbox.StateCrashed, DBPID: 99999991, DBStartID: "1", SupervisorPID: self.PID, SupervisorStartID: self.StartID}
	eph := func(id string) sandbox.Instance { return sandbox.Instance{ID: id, Name: "eph-" + id, Ephemeral: true} }

	killed := writeInstance(t, h, eph("killed22"), dead, time.Minute)
	running := writeInstance(t, h, eph("running2"), busy, 2*time.Hour)
	starting := writeInstance(t, h, eph("startin2"), nil, 59*time.Minute)
	neverRan := writeInstance(t, h, eph("neverra2"), nil, 61*time.Minute)

	if _, err := h.mgr.Prune(context.Background(), PruneOptions{}); err != nil {
		t.Fatal(err)
	}
	assertExists(t, killed, false)
	assertExists(t, running, true)
	assertExists(t, starting, true)
	assertExists(t, neverRan, false)
}

func TestPruneRemovesOnlyKnownLeftovers(t *testing.T) {
	h := newTestHarness(t, nil)
	layout := h.mgr.Layout
	shop := upStopped(t, h, "shop")
	if _, err := h.mgr.SnapSave(context.Background(), "shop", snapshot.SaveOptions{Name: "v1"}); err != nil {
		t.Fatal(err)
	}
	inst := layout.InstanceDir(shop.ID)
	snaps := layout.SnapshotsDir(shop.ID)
	root := filepath.Dir(inst)
	engines := layout.EnginesDir()

	noInstance := filepath.Join(root, "nofile22")
	gone := []string{
		noInstance,
		filepath.Join(root, ".trash-abcd2222-0123456789ab"),
		filepath.Join(inst, "data.next-0123456789ab"),
		filepath.Join(inst, "data.prev-0123456789ab"),
		filepath.Join(snaps, ".tmp-0123456789ab"),
		filepath.Join(snaps, ".old-0123456789ab"), // v1 was replaced
		filepath.Join(snaps, ".del-0123456789ab"),
		filepath.Join(engines, "mysql-8.4.13-linux-amd64.tmp-0123456789ab"),
	}
	stay := []string{
		filepath.Join(root, "my-notes"),
		filepath.Join(snaps, "v1.old-schema"),
		filepath.Join(snaps, "load.tmp-2024"),
		filepath.Join(snaps, ".old-111111111111"), // nothing tells which snapshot it is
		filepath.Join(engines, "mysql-8.0.46-linux-amd64.tmp-0123456789ab"),
		filepath.Join(engines, "mysql-8.4.13-linux-amd64"),
	}
	for _, dir := range append(append([]string{}, gone...), stay...) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := sandbox.WriteSnapshotMeta(filepath.Join(snaps, ".old-0123456789ab", "snapshot.json"), sandbox.SnapshotMeta{Name: "v1"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"v1.old-schema", "load.tmp-2024"} { // made before such names were refused
		if err := sandbox.WriteSnapshotMeta(filepath.Join(snaps, name, "snapshot.json"), sandbox.SnapshotMeta{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	marker := `{"family":"mysql","version":"8.4.13","os":"linux","arch":"amd64"}`
	if err := os.WriteFile(filepath.Join(engines, "mysql-8.4.13-linux-amd64", ".verified"), []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(inst, "credentials.json.tmp-0123456789ab")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	gone = append(gone, secret)

	// An installation of this engine is running.
	lock, ok, err := flock.TryAcquire(layout.EngineLockPath("mysql-8.0.46-linux-amd64"))
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	defer func() { _ = lock.Release() }()

	if _, err := h.mgr.Prune(context.Background(), PruneOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, path := range gone {
		assertExists(t, path, false)
	}
	for _, path := range append(stay, inst, layout.DataDir(shop.ID), filepath.Join(snaps, "v1"), layout.CredentialsPath(shop.ID)) {
		assertExists(t, path, true)
	}
}

// "snap save --force" was killed between its two renames.
func TestPrunePutsAReplacedSnapshotBack(t *testing.T) {
	h := newTestHarness(t, nil)
	shop := upStopped(t, h, "shop")
	if _, err := h.mgr.SnapSave(context.Background(), "shop", snapshot.SaveOptions{Name: "v1"}); err != nil {
		t.Fatal(err)
	}
	snaps := h.mgr.Layout.SnapshotsDir(shop.ID)
	old := filepath.Join(snaps, ".old-0123456789ab")
	if err := os.Rename(filepath.Join(snaps, "v1"), old); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(filepath.Join(snaps, ".tmp-0123456789ab"), os.DirFS(old)); err != nil {
		t.Fatal(err)
	}

	want := []string{"remove .tmp-0123456789ab", "repair v1"}
	if got := pruneActions(t, h, PruneOptions{DryRun: true}); !slices.Equal(got, want) {
		t.Errorf("dry run = %v, want %v", got, want)
	}
	assertExists(t, old, true)
	if got := pruneActions(t, h, PruneOptions{}); !slices.Equal(got, want) {
		t.Errorf("prune = %v, want %v", got, want)
	}
	if entries, err := os.ReadDir(snaps); err != nil || len(entries) != 1 || entries[0].Name() != "v1" {
		t.Errorf("snapshots = %v, %v, want v1", entries, err)
	}
	if got := pruneActions(t, h, PruneOptions{}); len(got) != 0 {
		t.Errorf("second prune = %v", got)
	}
}

// data.prev-* is the only copy of the data when a restore was interrupted.
func TestPruneKeepsPreviousDataWithoutData(t *testing.T) {
	h := newTestHarness(t, nil)
	shop := upStopped(t, h, "shop")
	prev := filepath.Join(h.mgr.Layout.InstanceDir(shop.ID), "data.prev-0123456789ab")
	if err := os.Rename(h.mgr.Layout.DataDir(shop.ID), prev); err != nil {
		t.Fatal(err)
	}
	if _, err := h.mgr.Prune(context.Background(), PruneOptions{}); err != nil {
		t.Fatal(err)
	}
	assertExists(t, filepath.Join(prev, "ibdata1"), true)
}

func TestPruneNeverRemovesByUncertainAge(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	// Started 10 days ago and in use until a reboot: nothing says when that was.
	crashed := upStopped(t, h, "crashed")
	ageSandbox(t, h, crashed.ID, 10*testDay)
	if err := sandbox.WriteRuntimeState(h.mgr.Layout.RuntimeJSONPath(crashed.ID), sandbox.RuntimeState{
		State: sandbox.StateCrashed, DBPID: 99999991, DBStartID: "1", StartedAt: h.now.Add(-10 * testDay),
	}); err != nil {
		t.Fatal(err)
	}
	// A copy still says that it belongs to another sandbox.
	aged := upStopped(t, h, "aged")
	ageSandbox(t, h, aged.ID, 10*testDay)
	copied := h.mgr.Layout.InstanceDir("copied22")
	if err := os.CopyFS(copied, os.DirFS(h.mgr.Layout.InstanceDir(aged.ID))); err != nil {
		t.Fatal(err)
	}
	h.sup.states = map[string]sandbox.RuntimeState{}

	if _, err := h.mgr.Prune(ctx, PruneOptions{OlderThan: 7 * testDay}); err != nil {
		t.Fatal(err)
	}
	assertExists(t, h.mgr.Layout.DataDir(crashed.ID), true)
	assertExists(t, copied, true)
	assertExists(t, h.mgr.Layout.InstanceDir(aged.ID), false)
	if names := registeredNames(t, h); names["crashed"] != crashed.ID || names["aged"] != "" {
		t.Errorf("names = %v", names)
	}
}

// A sandbox that lost its instance.json keeps its name, so that it stays
// visible and can be repaired or removed.
func TestPruneKeepsNamedSandboxWithoutInstanceJSON(t *testing.T) {
	h := newTestHarness(t, nil)
	shop := upStopped(t, h, "shop")
	if err := os.Remove(h.mgr.Layout.InstanceJSONPath(shop.ID)); err != nil {
		t.Fatal(err)
	}
	setAge(t, h, h.mgr.Layout.InstanceDir(shop.ID), 100*testDay)
	for range 2 {
		if _, err := h.mgr.Prune(context.Background(), PruneOptions{OlderThan: testDay}); err != nil {
			t.Fatal(err)
		}
	}
	assertExists(t, h.mgr.Layout.DataDir(shop.ID), true)
	if registeredNames(t, h)["shop"] != shop.ID {
		t.Error("the name is gone")
	}
	if _, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop"}); err == nil {
		t.Error("up silently replaced the damaged sandbox")
	}
}

// pruneActions runs Prune and returns "action name" for every item.
func pruneActions(t *testing.T, h *testHarness, opts PruneOptions) []string {
	t.Helper()
	res, err := h.mgr.Prune(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prune(%+v): %v", opts, err)
	}
	var got []string
	for _, item := range res.Items {
		if item.Reason == "" || item.AgeSeconds < 0 {
			t.Errorf("incomplete item %+v", item)
		}
		got = append(got, string(item.Action)+" "+item.Name)
	}
	slices.Sort(got)
	return got
}

func TestPruneNamedSandboxesOnlyByExplicitAge(t *testing.T) {
	h := newTestHarness(t, nil)
	ids := map[string]string{}
	for _, name := range []string{"old", "old-snap", "recent"} {
		ids[name] = upStopped(t, h, name).ID
	}
	if _, err := h.mgr.SnapSave(context.Background(), "old-snap", snapshot.SaveOptions{Name: "s1"}); err != nil {
		t.Fatal(err)
	}
	ageSandbox(t, h, ids["old"], 30*testDay)
	ageSandbox(t, h, ids["old-snap"], 30*testDay)
	ageSandbox(t, h, ids["recent"], 6*testDay)

	for _, step := range []struct {
		opts PruneOptions
		want []string
	}{
		{PruneOptions{}, nil},
		{PruneOptions{Force: true}, nil},
		{PruneOptions{OlderThan: 7 * testDay, DryRun: true}, []string{"keep old-snap", "remove old"}},
		{PruneOptions{OlderThan: 7 * testDay}, []string{"keep old-snap", "remove old"}},
		{PruneOptions{OlderThan: 7 * testDay}, []string{"keep old-snap"}},
		{PruneOptions{OlderThan: 7 * testDay, Force: true, DryRun: true}, []string{"remove old-snap"}},
		{PruneOptions{OlderThan: 7 * testDay, Force: true}, []string{"remove old-snap"}},
	} {
		if got := pruneActions(t, h, step.opts); !slices.Equal(got, step.want) {
			t.Fatalf("Prune(%+v) = %q, want %q", step.opts, got, step.want)
		}
	}
	if names := registeredNames(t, h); len(names) != 1 || names["recent"] != ids["recent"] {
		t.Errorf("names = %v, want only recent", names)
	}
}

func TestPruneDryRunTellsTheSameAndChangesNothing(t *testing.T) {
	h := newTestHarness(t, nil)
	shop := upStopped(t, h, "shop")
	ageSandbox(t, h, shop.ID, 30*testDay)
	root := filepath.Dir(h.mgr.Layout.InstanceDir(shop.ID))
	for _, name := range []string{"nofile22", ".trash-abcd2222-0123456789ab", "my-notes"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	before := treeOf(t, h.mgr.Layout.StateDir)

	opts := PruneOptions{OlderThan: testDay, DryRun: true}
	planned, err := h.mgr.Prune(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if after := treeOf(t, h.mgr.Layout.StateDir); !slices.Equal(before, after) {
		t.Errorf("the dry run changed files:\n%q\n%q", before, after)
	}
	opts.DryRun = false
	done, err := h.mgr.Prune(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(planned.Items, done.Items) {
		t.Errorf("dry run:\n%+v\nreal run:\n%+v", planned.Items, done.Items)
	}
}

// treeOf lists the files below dir, without the lock files.
func treeOf(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if !strings.HasSuffix(path, ".lock") {
			files = append(files, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestPruneGoesOnAfterAFailure(t *testing.T) {
	h := newTestHarness(t, nil)
	dead := &sandbox.RuntimeState{State: sandbox.StateCrashed, DBPID: 99999991, DBStartID: "1"}
	busy := writeInstance(t, h, sandbox.Instance{ID: "aaaabusy", Ephemeral: true}, dead, time.Hour)
	free := writeInstance(t, h, sandbox.Instance{ID: "zzzzfree", Ephemeral: true}, dead, time.Hour)
	proctest.StartServer(t, filepath.Join(busy, "data"))

	res, err := h.mgr.Prune(context.Background(), PruneOptions{})
	if sandbox.ExitCode(err) != sandbox.ExitRuntime {
		t.Errorf("err = %v, want exit code 1", err)
	}
	if len(res.Items) != 2 || res.Items[0].Action != PruneFailed || res.Items[1].Action != PruneRemove {
		t.Errorf("items = %+v, want a failure and a removal", res.Items)
	}
	assertExists(t, filepath.Join(busy, "data", "mysql.ibd"), true)
	assertExists(t, free, false)
}

func TestNewerAndDamagedStateIsListedAndKept(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()
	newer, damaged := upStopped(t, h, "newer"), upStopped(t, h, "damaged")
	ageSandbox(t, h, newer.ID, 30*testDay)
	ageSandbox(t, h, damaged.ID, 30*testDay)
	for id, content := range map[string]string{newer.ID: `{"schema_version": 2, "id": "x"}`, damaged.ID: `{`} {
		if err := os.WriteFile(h.mgr.Layout.InstanceJSONPath(id), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if got, want := pruneActions(t, h, PruneOptions{OlderThan: testDay, Force: true}), []string{"keep damaged", "keep newer"}; !slices.Equal(got, want) {
		t.Errorf("Prune = %q, want %q", got, want)
	}
	list, err := h.mgr.List(ctx)
	if err != nil || len(list) != 2 || list[0].Problem == "" || !strings.Contains(list[1].Problem, "written by a newer version") {
		t.Errorf("List = %+v, %v, want two sandboxes with a problem", list, err)
	}

	for name, run := range map[string]func() error{
		"rm --force": func() error { return h.mgr.Remove(ctx, "newer", true) },
		"up":         func() error { _, err := h.mgr.Up(ctx, UpOptions{Name: "newer"}); return err },
		"down --rm":  func() error { _, err := h.mgr.Down(ctx, DownOptions{Name: "newer", Remove: true}); return err },
	} {
		if err := run(); !errors.Is(err, sandbox.ErrNewerState) || !strings.Contains(err.Error(), newer.ID) {
			t.Errorf("%s: got %v, want ErrNewerState with the folder", name, err)
		}
	}
	assertExists(t, h.mgr.Layout.DataDir(newer.ID), true)
}

// The last write of a stop can be missing: the computer went down, or the disk was full.
func TestPruneCountsTheStopRequestAsUse(t *testing.T) {
	h := newTestHarness(t, nil)
	shop := upStopped(t, h, "shop")
	ageSandbox(t, h, shop.ID, 30*testDay)
	rt, err := sandbox.ReadRuntimeState(h.mgr.Layout.RuntimeJSONPath(shop.ID))
	if err != nil {
		t.Fatal(err)
	}
	hourAgo := h.now.Add(-time.Hour)
	rt.StoppedAt, rt.StopRequestedAt = time.Time{}, &hourAgo
	h.sup.states[shop.ID] = rt
	if got := pruneActions(t, h, PruneOptions{OlderThan: 7 * testDay}); len(got) != 0 {
		t.Errorf("Prune = %q, want nothing", got)
	}
	assertExists(t, h.mgr.Layout.DataDir(shop.ID), true)
}

// ports.json is only a cache. On a full disk prune is there to make room.
func TestPruneWhenThePortsCannotBeSaved(t *testing.T) {
	h := newTestHarness(t, nil)
	if err := os.MkdirAll(filepath.Join(h.mgr.Layout.PortsPath(), "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	var warnings []string
	h.mgr.Warn = func(msg string) { warnings = append(warnings, msg) }
	if _, err := h.mgr.Prune(context.Background(), PruneOptions{}); err != nil {
		t.Errorf("Prune = %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "ports") {
		t.Errorf("warnings: %q", warnings)
	}
}
