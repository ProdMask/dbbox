package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func snapshotNames(t *testing.T, instDir string) []string {
	t.Helper()
	list, err := List(instDir)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	names := []string{}
	for _, meta := range list {
		names = append(names, meta.Name)
	}
	return names
}

func writeOrders(t *testing.T, dataDir, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dataDir, "app", "orders.ibd"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readOrders(t *testing.T, dataDir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dataDir, "app", "orders.ibd"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// interruptOverwrite leaves what a kill between the two renames of
// "snap save --force" leaves: the old snapshot without its name, and the new one
// that has not got it yet.
func interruptOverwrite(t *testing.T, snapsDir, name string) {
	t.Helper()
	old := filepath.Join(snapsDir, ".old-0123456789ab")
	if err := os.Rename(filepath.Join(snapsDir, name), old); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(filepath.Join(snapsDir, ".tmp-0123456789ab"), os.DirFS(old)); err != nil {
		t.Fatal(err)
	}
}

func TestInterruptedOverwriteKeepsTheOldSnapshot(t *testing.T) {
	ctx := context.Background()
	for name, next := range map[string]func(*Manager, sandbox.Instance) error{
		"save another": func(m *Manager, inst sandbox.Instance) error {
			_, err := m.Save(ctx, inst, SaveOptions{Name: "other"})
			return err
		},
		"save without --force": func(m *Manager, inst sandbox.Instance) error {
			if _, err := m.Save(ctx, inst, SaveOptions{Name: "clean"}); sandbox.ExitCode(err) != sandbox.ExitUsage {
				return errors.New("the snapshot was replaced without --force")
			}
			return nil
		},
		"restore": func(m *Manager, inst sandbox.Instance) error {
			_, err := m.Restore(ctx, inst, RestoreOptions{Name: "clean"})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			layout, inst, instDir := setupTestInstance(t)
			mgr := &Manager{Layout: layout}
			writeOrders(t, layout.DataDir(inst.ID), "old snapshot")
			if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "clean"}); err != nil {
				t.Fatal(err)
			}
			writeOrders(t, layout.DataDir(inst.ID), "live")
			interruptOverwrite(t, layout.SnapshotsDir(inst.ID), "clean")

			if got := snapshotNames(t, instDir); !reflect.DeepEqual(got, []string{"clean"}) {
				t.Errorf("List = %v, want the snapshot that was being replaced", got)
			}
			if err := next(mgr, inst); err != nil {
				t.Fatal(err)
			}
			if got := readOrders(t, filepath.Join(layout.SnapshotDir(inst.ID, "clean"), "data")); got != "old snapshot" {
				t.Errorf("snapshot content = %q", got)
			}
			if name == "restore" && readOrders(t, layout.DataDir(inst.ID)) != "old snapshot" {
				t.Error("the snapshot was not restored")
			}
		})
	}
}

func TestRemovedSnapshotDoesNotComeBack(t *testing.T) {
	ctx := context.Background()
	layout, inst, instDir := setupTestInstance(t)
	mgr := &Manager{Layout: layout}
	for _, name := range []string{"clean", "other"} {
		if _, err := mgr.Save(ctx, inst, SaveOptions{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	interruptOverwrite(t, layout.SnapshotsDir(inst.ID), "clean")
	if err := mgr.Remove(ctx, inst, "clean"); err != nil {
		t.Fatalf("Remove of a snapshot that was being replaced: %v", err)
	}
	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "third"}); err != nil {
		t.Fatal(err)
	}
	if got := snapshotNames(t, instDir); !reflect.DeepEqual(got, []string{"other", "third"}) {
		t.Errorf("snapshots = %v", got)
	}
}

// A folder of an earlier overwrite can still be there because a program had a
// file in it open.
func TestNewestReplacedSnapshotWins(t *testing.T) {
	layout, inst, instDir := setupTestInstance(t)
	snaps := layout.SnapshotsDir(inst.ID)
	for dir, note := range map[string]string{".old-000000000000": "older", ".old-111111111111": "newer", ".old-222222222222": "oldest"} {
		age := map[string]time.Duration{"newer": 1, "older": 2, "oldest": 3}[note] * time.Hour
		if err := os.MkdirAll(filepath.Join(snaps, dir), 0o700); err != nil {
			t.Fatal(err)
		}
		meta := sandbox.SnapshotMeta{Name: "clean", Note: note, CreatedAt: time.Now().Add(-age)}
		if err := sandbox.WriteSnapshotMeta(filepath.Join(snaps, dir, "snapshot.json"), meta); err != nil {
			t.Fatal(err)
		}
	}
	for _, when := range []string{"before", "after"} {
		list, err := List(instDir)
		if err != nil || len(list) != 1 || list[0].Note != "newer" {
			t.Fatalf("%s the recovery List = %+v, %v", when, list, err)
		}
		if err := RecoverReplaced(instDir); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(snaps)
	if err != nil || len(entries) != 1 || entries[0].Name() != "clean" {
		t.Errorf("after the recovery: %v, %v", entries, err)
	}
}

// Folders that only look like staging folders belong to the user.
func TestListShowsEveryFolderWithoutALeadingDot(t *testing.T) {
	layout, inst, instDir := setupTestInstance(t)
	for _, name := range []string{"v1.old-schema", "load.tmp-2024"} {
		dir := layout.SnapshotDir(inst.ID, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := sandbox.WriteSnapshotMeta(filepath.Join(dir, "snapshot.json"), sandbox.SnapshotMeta{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	if got := snapshotNames(t, instDir); !reflect.DeepEqual(got, []string{"load.tmp-2024", "v1.old-schema"}) {
		t.Errorf("List = %v", got)
	}
}
