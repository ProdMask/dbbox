package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
)

func cachedFiles(t *testing.T, layout sandbox.Layout, key string) string {
	t.Helper()
	dir := filepath.Join(layout.EnginesDir(), key)
	for _, name := range []string{"bin/server", "share/errmsg", "lib/plugin/a", verifiedSentinelName} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func countFiles(dir string) int {
	n := 0
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return nil
	})
	return n
}

func TestRemoveCached_DeletesAllOrNothing(t *testing.T) {
	layout := sandbox.Layout{CacheDir: t.TempDir()}
	key := EngineCacheKey("mysql", "8.4.13", runtime.GOOS, runtime.GOARCH)
	dir := cachedFiles(t, layout, key)
	m := &Manager{Layout: layout}

	if runtime.GOOS == "windows" {
		inUse, err := os.Open(filepath.Join(dir, "share", "errmsg"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = m.RemoveCached(context.Background(), sandbox.EngineSpec{Family: "mysql", Version: "8.4"}, false)
		_ = inUse.Close()
		if err == nil || !strings.Contains(err.Error(), "in use") {
			t.Fatalf("got %v", err)
		}
		if n := countFiles(dir); n != 4 {
			t.Fatalf("%d of 4 files are left of an engine in use", n)
		}
	}
	removed, err := m.RemoveCached(context.Background(), sandbox.EngineSpec{Family: "mysql", Version: "8.4"}, false)
	if err != nil || len(removed) != 1 || removed[0] != "mysql@8.4.13" {
		t.Fatalf("removed %q, %v", removed, err)
	}
	left, _ := os.ReadDir(layout.EnginesDir())
	if len(left) > 0 {
		t.Fatalf("left behind: %v", left)
	}
}

func TestRemoveCached_StopsWaitingWhenCancelled(t *testing.T) {
	layout := sandbox.Layout{CacheDir: t.TempDir()}
	key := EngineCacheKey("mysql", "8.4.13", runtime.GOOS, runtime.GOARCH)
	dir := cachedFiles(t, layout, key)
	lock, err := flock.Acquire(context.Background(), layout.EngineLockPath(key))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err = (&Manager{Layout: layout}).RemoveCached(ctx, sandbox.EngineSpec{Family: "mysql", Version: "8.4"}, false)
	if !errors.Is(err, context.DeadlineExceeded) || countFiles(dir) != 4 {
		t.Fatalf("%d files left, %v", countFiles(dir), err)
	}
}

// The template of an installed or given server has no engine in the cache.
func TestRemoveCached_TemplateWithoutCachedEngine(t *testing.T) {
	layout := sandbox.Layout{CacheDir: t.TempDir()}
	tpl := filepath.Join(layout.TemplatesDir(), TemplateCacheKey("mysql", "8.4.13", 0))
	if err := os.MkdirAll(tpl, 0o700); err != nil {
		t.Fatal(err)
	}
	m := &Manager{Layout: layout}
	spec := sandbox.EngineSpec{Family: "mysql", Version: "8.4"}
	if _, err := m.RemoveCached(context.Background(), spec, false); err == nil {
		t.Fatal("no error although nothing was removed")
	}
	if removed, err := m.RemoveCached(context.Background(), spec, true); err != nil || len(removed) != 0 {
		t.Fatalf("the template was removed, but: %q, %v", removed, err)
	}
	if isExistingDir(tpl) {
		t.Fatal("the template is still there")
	}
}
