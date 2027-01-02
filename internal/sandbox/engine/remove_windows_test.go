package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// "engine rm --force", and an engine that is installed again because it is damaged.
func TestEngineOfARunningServerStays(t *testing.T) {
	layout := sandbox.Layout{CacheDir: t.TempDir()}
	key := EngineCacheKey("mysql", "8.4.13", runtime.GOOS, runtime.GOARCH)
	dir := cachedFiles(t, layout, key)
	if err := writeMarker(dir, verifiedMarker{Key: key, Family: "mysql", Version: "8.4.13", OS: runtime.GOOS, Arch: runtime.GOARCH}); err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	server := exec.Command(filepath.Join(dir, "bin", "mysqld.exe"))
	if err := os.WriteFile(server.Path, program, 0o755); err != nil {
		t.Fatal(err)
	}
	server.Env = append(os.Environ(), sleepEnv+"=1")
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	stop := func() { _ = server.Process.Kill(); _ = server.Wait() }
	defer stop()

	spec := sandbox.EngineSpec{Family: "mysql", Version: "8.4"}
	if _, err := (&Manager{Layout: layout}).RemoveCached(context.Background(), spec, false); err == nil || !strings.Contains(err.Error(), "in use, nothing was deleted") {
		t.Errorf("RemoveCached = %v", err)
	}
	if err := clearEngineDir(dir); err == nil || !strings.Contains(err.Error(), "cannot replace") {
		t.Errorf("clearEngineDir = %v", err)
	}
	if n := countFiles(dir); n != 5 {
		t.Errorf("%d of 5 files are left", n)
	}
	stop()
	if _, err := (&Manager{Layout: layout}).RemoveCached(context.Background(), spec, false); err != nil {
		t.Errorf("RemoveCached afterwards: %v", err)
	}
	if left, _ := os.ReadDir(layout.EnginesDir()); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}
