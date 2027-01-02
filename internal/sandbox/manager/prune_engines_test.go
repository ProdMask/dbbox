package manager

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
)

func TestPruneRemovesUnfinishedEnginesAndOldDownloads(t *testing.T) {
	h := newTestHarness(t, nil)
	layout := h.mgr.Layout
	write := func(path string, age time.Duration) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		setAge(t, h, path, age)
		return path
	}
	engineDir := func(name string) string {
		dir := filepath.Join(layout.EnginesDir(), name)
		write(filepath.Join(dir, "bin", "mysqld"), 0)
		return dir
	}
	// These archives belong to engines that dbbox can install.
	entry := func(spec, goos, arch string) engine.ManifestEntry {
		s, err := sandbox.ValidateEngineSpec(spec)
		if err != nil {
			t.Fatal(err)
		}
		e, err := engine.ResolveManifestEntry(s, goos, arch)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	idle, busy := entry("mysql@8.4", "windows", "amd64"), entry("mariadb@11.8", "linux", "amd64")
	part := func(name string) string { return filepath.Join(layout.DownloadsDir(), name+".part") }

	unfinished := engineDir("mysql-8.0.45-linux-amd64")
	complete := engineDir("mysql-8.4.13-linux-amd64")
	write(filepath.Join(complete, ".verified"), 0)
	if err := os.WriteFile(filepath.Join(complete, ".verified"), []byte(`{"family":"mysql","version":"8.4.13","os":"linux","arch":"amd64"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	gone := []string{
		unfinished,
		write(part(idle.SHA256), 25*time.Hour),
		write(part("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"), 100*time.Hour), // of an older dbbox
	}
	stay := []string{
		complete,
		engineDir("mysql-8.0.46-linux-amd64"),
		engineDir("my own server"),
		write(part("1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"), 23*time.Hour),
		write(part(busy.SHA256), 48*time.Hour),
		write(filepath.Join(layout.DownloadsDir(), "notes.txt"), 100*time.Hour),
	}
	for _, key := range []string{"mysql-8.0.46-linux-amd64", engine.EngineCacheKey("mariadb", busy.Version, "linux", "amd64")} {
		lock, ok, err := flock.TryAcquire(layout.EngineLockPath(key)) // An installation is running.
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		defer func() { _ = lock.Release() }()
	}

	if _, err := h.mgr.Prune(context.Background(), PruneOptions{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	for _, path := range append(gone, stay...) {
		assertExists(t, path, true)
	}
	res, err := h.mgr.Prune(context.Background(), PruneOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range gone {
		assertExists(t, path, false)
	}
	for _, path := range stay {
		assertExists(t, path, true)
	}
	if len(res.Items) != len(gone) {
		t.Errorf("%d items, want %d: %+v", len(res.Items), len(gone), res.Items)
	}
}
