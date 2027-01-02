//go:build unix

package dbbox_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ProdMask/dbbox"
	"github.com/ProdMask/dbbox/internal/standin"
)

// A copied state folder has the same IDs, and both use the same runtime folder.
func TestCopiedStateFolder(t *testing.T) {
	root, engine, ctx := t.TempDir(), standin.Engine(t), timeout(t)
	open := func(name string) *dbbox.Manager {
		box, err := dbbox.New(dbbox.Options{
			StateDir: filepath.Join(root, name), CacheDir: filepath.Join(root, "c"), RuntimeDir: filepath.Join(root, "r"), Offline: true,
		})
		must(t, err)
		t.Cleanup(func() { _ = box.Remove(ctx, "shop", dbbox.RemoveOptions{Force: true}) })
		return box
	}
	original := open("original")
	_, err := original.Up(ctx, dbbox.UpOptions{Name: "shop", Engine: "mariadb@11.8", EngineDir: engine})
	must(t, err)
	must(t, original.Down(ctx, "shop", dbbox.DownOptions{}))
	must(t, os.CopyFS(filepath.Join(root, "copy"), os.DirFS(filepath.Join(root, "original"))))
	copied := open("copy")

	first, err := original.Up(ctx, dbbox.UpOptions{Name: "shop"})
	must(t, err)
	second, err := copied.Up(ctx, dbbox.UpOptions{Name: "shop"})
	must(t, err)
	if first.Socket == second.Socket || first.Port == second.Port {
		t.Errorf("original on %s and %d, copy on %s and %d", first.Socket, first.Port, second.Socket, second.Port)
	}
	if err := original.Down(ctx, "shop", dbbox.DownOptions{}); err != nil {
		t.Errorf("Down of the original: %v", err)
	}
	must(t, original.Remove(ctx, "shop", dbbox.RemoveOptions{}))
	if _, err := os.Stat(second.Socket); err != nil {
		t.Errorf("the socket of the copy: %v", err)
	}
	if s, err := copied.Inspect(ctx, "shop"); err != nil || s.State != dbbox.StateRunning {
		t.Errorf("the copy: %+v, %v", s, err)
	}
	must(t, copied.Down(ctx, "shop", dbbox.DownOptions{}))
}

// The files of the copy still name the server of the original.
func TestStateFolderCopiedWhileASandboxRuns(t *testing.T) {
	root, engine, ctx := t.TempDir(), standin.Engine(t), timeout(t)
	open := func(name string) *dbbox.Manager {
		box, err := dbbox.New(dbbox.Options{
			StateDir: filepath.Join(root, name), CacheDir: filepath.Join(root, "c"), RuntimeDir: filepath.Join(root, "r"), Offline: true,
		})
		must(t, err)
		t.Cleanup(func() { _ = box.Remove(ctx, "shop", dbbox.RemoveOptions{Force: true}) })
		return box
	}
	original := open("original")
	first, err := original.Up(ctx, dbbox.UpOptions{Name: "shop", Engine: "mariadb@11.8", EngineDir: engine})
	must(t, err)
	must(t, os.CopyFS(filepath.Join(root, "copy"), os.DirFS(filepath.Join(root, "original"))))
	copied := open("copy")

	if s, err := copied.Inspect(ctx, "shop"); err != nil || s.State != dbbox.StateStopped {
		t.Errorf("the copy before its first start: %s, %v", s.State, err)
	}
	must(t, copied.Down(ctx, "shop", dbbox.DownOptions{}))
	second, err := copied.Up(ctx, dbbox.UpOptions{Name: "shop"})
	must(t, err)
	if second.Action != dbbox.ActionStarted || second.Port == first.Port || second.DataDir == first.DataDir {
		t.Errorf("the copy was %s on port %d with %s", second.Action, second.Port, second.DataDir)
	}
	must(t, copied.Down(ctx, "shop", dbbox.DownOptions{}))
	must(t, copied.Remove(ctx, "shop", dbbox.RemoveOptions{Force: true}))
	if s, err := original.Inspect(ctx, "shop"); err != nil || s.State != dbbox.StateRunning {
		t.Errorf("the original: %s, %v", s.State, err)
	}
	if _, err := os.Stat(first.Socket); err != nil {
		t.Errorf("the socket of the original: %v", err)
	}
}
