package manager

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
)

// cachedEngine puts a small mysql 8.4.13 into the engine cache and makes the
// manager use the real cache code, without a network.
func cachedEngine(t *testing.T, h *testHarness) string {
	t.Helper()
	return cachedEngineOf(t, h, "8.4.13")
}

func cachedEngineOf(t *testing.T, h *testHarness, version string) string {
	t.Helper()
	dir := filepath.Join(h.mgr.Layout.EnginesDir(), engine.EngineCacheKey("mysql", version, runtime.GOOS, runtime.GOARCH))
	server := "mysqld"
	if runtime.GOOS == "windows" {
		server += ".exe"
	}
	for name, body := range map[string]string{
		"bin/" + server: "bin",
		"share/errmsg":  "messages",
		".verified": `{"family":"mysql","version":"` + version + `","os":"` + runtime.GOOS + `","arch":"` + runtime.GOARCH + `","start_checked":true,
			"files":[{"path":"bin/` + server + `","size":3},{"path":"share/errmsg","size":8}]}`,
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.mgr.EngineManager = &engine.Manager{Layout: h.mgr.Layout, Offline: true}
	return dir
}

func TestUp_ChecksTheEngineOfAnExistingSandbox(t *testing.T) {
	h := newTestHarness(t, nil)
	dir := cachedEngine(t, h)
	ctx := context.Background()
	if _, err := h.mgr.Up(ctx, UpOptions{Name: "shop"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.mgr.Down(ctx, DownOptions{Name: "shop"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "share", "errmsg")); err != nil {
		t.Fatal(err)
	}
	_, err := h.mgr.Up(ctx, UpOptions{Name: "shop"})
	if err == nil || !strings.Contains(err.Error(), "share/errmsg is missing") {
		t.Fatalf("got %v, want the missing file", err)
	}
	if h.sup.startCalls != 1 {
		t.Fatalf("server was started %d times, want only the first start", h.sup.startCalls)
	}
	if _, err := h.mgr.EngineVerifySpec(ctx, "mysql@8.4"); sandbox.ExitCode(err) != sandbox.ExitIntegrity || !strings.Contains(err.Error(), "share/errmsg is missing") {
		t.Fatalf("engine verify: %v", err)
	}
}

// installedServer is a driver that finds a server in dir and nothing else.
type installedServer struct {
	engine.Driver
	dir string
}

func (d installedServer) DetectSystemInstall(sandbox.EngineSpec) (string, bool) {
	return d.dir, d.dir != ""
}

func TestUpAndInspect_ShowWhereTheEngineComesFrom(t *testing.T) {
	ctx := context.Background()
	check := func(t *testing.T, h *testHarness, opts UpOptions, wantDir, wantSource string) {
		t.Helper()
		for _, what := range []string{"new", "attached"} {
			res, err := h.mgr.Up(ctx, opts)
			if err != nil {
				t.Fatal(err)
			}
			if res.EngineDir != wantDir || res.EngineSource != wantSource {
				t.Errorf("up, %s: %q %q, want %q %q", what, res.EngineDir, res.EngineSource, wantDir, wantSource)
			}
		}
		detail, err := h.mgr.Inspect(ctx, opts.Name)
		if err != nil {
			t.Fatal(err)
		}
		if detail.EngineDir != wantDir || detail.EngineSource != wantSource {
			t.Errorf("inspect: %q %q, want %q %q", detail.EngineDir, detail.EngineSource, wantDir, wantSource)
		}
	}

	t.Run("downloaded", func(t *testing.T) {
		h := newTestHarness(t, nil)
		check(t, h, UpOptions{Name: "a"}, cachedEngine(t, h), "downloaded")
	})
	t.Run("downloaded, and another folder of the user", func(t *testing.T) {
		h := newTestHarness(t, nil)
		check(t, h, UpOptions{Name: "a", Engine: "mysql@8.4", DefaultEngineDir: t.TempDir()}, cachedEngine(t, h), "downloaded")
	})
	t.Run("given", func(t *testing.T) {
		h := newTestHarness(t, nil)
		dir := t.TempDir()
		check(t, h, UpOptions{Name: "a", EngineDir: dir}, dir, "given")
	})
	t.Run("system", func(t *testing.T) {
		h := newTestHarness(t, nil)
		dir := t.TempDir()
		h.mgr.Hooks.DriverForFn = func(family string) (engine.Driver, error) {
			d, err := engine.DriverFor(family)
			return installedServer{d, dir}, err
		}
		check(t, h, UpOptions{Name: "a"}, dir, "system")
	})
}
