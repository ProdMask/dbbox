package manager

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
	"github.com/ProdMask/dbbox/internal/sandbox/snapshot"
)

// serverVersionMain is a server program that only knows --version. The version
// is in a file of its folder, so that a test can upgrade it.
func serverVersionMain() {
	base := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	if base != "mysqld" && base != "mariadbd" {
		return
	}
	version, err := os.ReadFile(filepath.Join(filepath.Dir(os.Args[0]), "..", "version"))
	if err != nil {
		os.Exit(1)
	}
	if base == "mariadbd" {
		fmt.Printf("mariadbd  Ver %s-MariaDB for Linux on x86_64\n", version)
	} else {
		fmt.Printf("mysqld  Ver %s for Linux on x86_64 (MySQL Community Server - GPL)\n", version)
	}
	os.Exit(0)
}

func writeServer(t *testing.T, dir, server, version string) {
	t.Helper()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	client := map[string]string{"mysqld": "mysql", "mariadbd": "mariadb"}[server]
	for _, name := range []string{server, client} {
		dst := filepath.Join(dir, "bin", name+ext)
		if fileExists(dst) || os.Link(os.Args[0], dst) == nil {
			continue
		}
		copyFile(t, os.Args[0], dst)
	}
	if err := os.WriteFile(filepath.Join(dir, "version"), []byte(version), 0o600); err != nil {
		t.Fatal(err)
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

// systemServer finds the server in dir like the real search in PATH and the
// package folders does.
type systemServer struct {
	engine.Driver
	dir string
}

func (d systemServer) DetectSystemInstall(spec sandbox.EngineSpec) (string, bool) {
	b, err := os.ReadFile(filepath.Join(d.dir, "version"))
	return d.dir, err == nil && engineVersionCompatible(string(b), spec.Version)
}

// withSystemServer installs a server outside the engine cache and makes the
// manager use the real search, without a network.
func withSystemServer(t *testing.T, h *testHarness, server, version string) string {
	t.Helper()
	dir := filepath.Join(h.rootDir, "usr")
	writeServer(t, dir, server, version)
	find := func(family string) (engine.Driver, error) {
		d, err := engine.DriverFor(family)
		return systemServer{d, dir}, err
	}
	h.mgr.DriverFor, h.mgr.Hooks.DriverForFn = find, find
	h.mgr.EngineManager = &engine.Manager{Layout: h.mgr.Layout, Offline: true}
	return dir
}

// newSandboxOf makes a stopped sandbox of a server version.
func newSandboxOf(t *testing.T, h *testHarness, family, version, engineDir string) sandbox.Instance {
	t.Helper()
	inst := upStopped(t, h, "shop")
	inst.Engine, inst.Version, inst.EngineDir = family, version, engineDir
	if err := sandbox.WriteInstance(h.mgr.Layout.InstanceJSONPath(inst.ID), inst); err != nil {
		t.Fatal(err)
	}
	return inst
}

func storedInstance(t *testing.T, h *testHarness, id string) sandbox.Instance {
	t.Helper()
	inst, err := sandbox.ReadInstance(h.mgr.Layout.InstanceJSONPath(id))
	if err != nil {
		t.Fatal(err)
	}
	return inst
}

func TestUp_AfterAnUpgradeOfTheSystemServer(t *testing.T) {
	for _, tc := range []struct {
		name, installed string
		started         bool
	}{
		{"same", "11.8.9", true},
		{"later patch", "11.8.10", true},
		{"earlier patch", "11.8.8", false},
		{"later series", "12.1.2", false},
		{"earlier series", "10.11.20", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t, nil)
			inst := newSandboxOf(t, h, "mariadb", "11.8.9", "")
			withSystemServer(t, h, "mariadbd", tc.installed)
			before := h.sup.startCalls

			res, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop"})
			stored := storedInstance(t, h, inst.ID).Version
			if !tc.started {
				if err == nil || h.sup.startCalls != before || stored != "11.8.9" {
					t.Fatalf("started=%v stored=%s err=%v", h.sup.startCalls != before, stored, err)
				}
				if msg := err.Error(); strings.Contains(msg, "11.8.9'") || !strings.Contains(msg, "mariadb") {
					t.Errorf("the hint can't work: %s", msg)
				}
				return
			}
			if err != nil || res.Instance.Version != tc.installed || stored != tc.installed {
				t.Fatalf("version %q, stored %q, err=%v", res.Instance.Version, stored, err)
			}
			told := strings.Contains(strings.Join(res.Warnings, "\n"), "now runs with mariadb "+tc.installed+", before with 11.8.9")
			if told != (tc.installed != "11.8.9") {
				t.Errorf("warnings: %q", res.Warnings)
			}
		})
	}
}

func TestSnapshotsAfterAnUpgradeOfTheSystemServer(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()
	inst := newSandboxOf(t, h, "mariadb", "11.8.9", "")
	dir := withSystemServer(t, h, "mariadbd", "11.8.9")
	var told []string
	h.mgr.Warn = func(msg string) { told = append(told, msg) }

	if _, err := h.mgr.Up(ctx, UpOptions{Name: "shop"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.mgr.SnapSave(ctx, "shop", snapshot.SaveOptions{Name: "old"}); err != nil {
		t.Fatal(err)
	}
	writeServer(t, dir, "mariadbd", "11.8.10") // The server still runs.
	if _, err := h.mgr.SQLClientCommand(ctx, "shop", sandbox.RoleRW); err != nil {
		t.Errorf("sql: %v", err)
	}
	if _, err := h.mgr.SnapSave(ctx, "shop", snapshot.SaveOptions{Name: "new"}); err != nil {
		t.Fatal(err)
	}
	if v := storedInstance(t, h, inst.ID).Version; v != "11.8.10" || len(told) != 1 {
		t.Fatalf("stored version %s, told %q", v, told)
	}
	if _, err := h.mgr.SnapRestore(ctx, "shop", snapshot.RestoreOptions{Name: "old"}); err != nil {
		t.Fatalf("restore of a snapshot of 11.8.9 with 11.8.10: %v", err)
	}
	if v := storedInstance(t, h, inst.ID).Version; v != "11.8.10" {
		t.Fatalf("stored version %s after the restore", v)
	}
}

func TestUp_GivenEngineFolder(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, version string) (*testHarness, string) {
		h := newTestHarness(t, nil)
		dir := filepath.Join(h.rootDir, "given")
		writeServer(t, dir, "mysqld", version)
		return h, dir
	}

	t.Run("new sandbox", func(t *testing.T) {
		h, dir := setup(t, "8.0.46")
		h.mgr.EngineManager = &engine.Manager{Layout: h.mgr.Layout, Offline: true}
		for _, spec := range []string{"", "mysql@8.4", "mysql@8.0.45", "mysql@8.0.45.1"} {
			_, err := h.mgr.Up(ctx, UpOptions{Name: "shop", Engine: spec, EngineDir: dir})
			if sandbox.ExitCode(err) != sandbox.ExitUsage || !strings.Contains(err.Error(), "--engine mysql@8.0") {
				t.Errorf("--engine %q with a 8.0.46 server: %v", spec, err)
			}
		}
		res, err := h.mgr.Up(ctx, UpOptions{Name: "shop", Engine: "mysql@8.0", EngineDir: dir})
		if err != nil || res.Instance.Version != "8.0.46" {
			t.Fatalf("version %q, err=%v", res.Instance.Version, err)
		}
		// A server of 8.0.46.1 calls itself 8.0.46. The same command works a second
		// time, while the sandbox runs and after "down".
		for _, want := range []UpAction{UpCreated, UpAttached, UpStarted} {
			res, err = h.mgr.Up(ctx, UpOptions{Name: "blog", Engine: "mysql@8.0.46.1", EngineDir: dir})
			if err != nil || res.Action != want || res.Instance.Version != "8.0.46" {
				t.Fatalf("%s, version %q, err=%v, want %s", res.Action, res.Instance.Version, err, want)
			}
			if want == UpAttached {
				if _, err := h.mgr.Down(ctx, DownOptions{Name: "blog"}); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := h.mgr.Up(ctx, UpOptions{Name: "blog", Engine: "mysql@8.0.45.1", EngineDir: dir}); sandbox.ExitCode(err) != sandbox.ExitUsage {
			t.Errorf("another version for a sandbox that exists: %v", err)
		}
	})

	t.Run("existing sandbox, other series", func(t *testing.T) {
		h, dir := setup(t, "8.4.13")
		inst := newSandboxOf(t, h, "mysql", "8.0.46", "")
		h.mgr.EngineManager = &engine.Manager{Layout: h.mgr.Layout, Offline: true}
		before := h.sup.startCalls
		_, err := h.mgr.Up(ctx, UpOptions{Name: "shop", EngineDir: dir})
		if sandbox.ExitCode(err) != sandbox.ExitUsage || !strings.Contains(err.Error(), "--recreate") || h.sup.startCalls != before {
			t.Fatalf("starts=%d err=%v", h.sup.startCalls-before, err)
		}
		if got := storedInstance(t, h, inst.ID); got.EngineDir != "" || got.Version != "8.0.46" {
			t.Errorf("stored %q %q", got.EngineDir, got.Version)
		}
	})

	t.Run("existing sandbox, other patch", func(t *testing.T) {
		h, dir := setup(t, "8.0.47")
		inst := newSandboxOf(t, h, "mysql", "8.0.46", "")
		h.mgr.EngineManager = &engine.Manager{Layout: h.mgr.Layout, Offline: true}
		res, err := h.mgr.Up(ctx, UpOptions{Name: "shop", EngineDir: dir})
		if err != nil || res.Instance.Version != "8.0.47" || !strings.Contains(strings.Join(res.Warnings, "\n"), "now runs with mysql 8.0.47") {
			t.Fatalf("version %q, warnings %q, err=%v", res.Instance.Version, res.Warnings, err)
		}
		if got := storedInstance(t, h, inst.ID); got.EngineDir != dir || got.Version != "8.0.47" {
			t.Errorf("stored %q %q", got.EngineDir, got.Version)
		}
	})

	t.Run("folder upgraded to another series meanwhile", func(t *testing.T) {
		h, dir := setup(t, "8.4.13")
		newSandboxOf(t, h, "mysql", "8.0.46", dir)
		h.mgr.EngineManager = &engine.Manager{Layout: h.mgr.Layout, Offline: true}
		before := h.sup.startCalls
		if _, err := h.mgr.Up(ctx, UpOptions{Name: "shop"}); err == nil || h.sup.startCalls != before {
			t.Fatalf("starts=%d err=%v", h.sup.startCalls-before, err)
		}
	})
}

// "engine rm" and "engine install" of a later dbbox leave a later patch in the cache.
func TestUp_TakesALaterPatchFromTheCache(t *testing.T) {
	h := newTestHarness(t, nil)
	inst := newSandboxOf(t, h, "mysql", "8.4.12", "")
	withSystemServer(t, h, "mysqld", "8.4.14")
	cachedEngine(t, h) // 8.4.13
	res, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop"})
	if err != nil || res.EngineSource != "downloaded" || storedInstance(t, h, inst.ID).Version != "8.4.13" {
		t.Fatalf("version %q from %q, err=%v", res.Instance.Version, res.EngineSource, err)
	}
}

// 8.4.13.1 is a later version than 8.4.13, and never replaced by it.
func TestUp_SecurityUpdateOfTheServer(t *testing.T) {
	for _, tc := range []struct {
		before, now string
		started     bool
	}{
		{"8.4.13", "8.4.13.1", true},
		{"8.4.13.1", "8.4.13.1", true},
		{"8.4.13.1", "8.4.13.2", true},
		{"8.4.13.2", "8.4.13.1", false},
		{"8.4.13.1", "8.4.13", false},
	} {
		t.Run(tc.before+" to "+tc.now, func(t *testing.T) {
			h := newTestHarness(t, nil)
			inst := newSandboxOf(t, h, "mysql", tc.before, "")
			withSystemServer(t, h, "mysqld", "8.0.46")
			cachedEngineOf(t, h, tc.now)
			res, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop"})
			stored := storedInstance(t, h, inst.ID).Version
			if !tc.started {
				if err == nil || stored != tc.before || !strings.Contains(err.Error(), "engine install mysql@8.4") {
					t.Fatalf("stored %s, %v", stored, err)
				}
				return
			}
			if err != nil || stored != tc.now || res.Instance.Version != tc.now {
				t.Fatalf("version %s, stored %s, %v", res.Instance.Version, stored, err)
			}
			told := strings.Contains(strings.Join(res.Warnings, "\n"), "now runs with mysql "+tc.now+", before with "+tc.before)
			if told != (tc.now != tc.before) {
				t.Errorf("warnings: %q", res.Warnings)
			}
		})
	}
}

// Who names a version exactly gets that one or an error, and the same answer each time.
func TestUp_NamedVersionIsGone(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)
	inst := newSandboxOf(t, h, "mysql", "8.4.13", "")
	cachedEngineOf(t, h, "8.4.13.1")
	before := h.sup.startCalls
	for range 2 {
		_, err := h.mgr.Up(ctx, UpOptions{Name: "shop", Engine: "mysql@8.4.13"})
		if err == nil || !strings.Contains(err.Error(), "8.4.13.1") || strings.Contains(err.Error(), "--recreate") || sandbox.ReasonOf(err) != sandbox.ReasonEngineNotFound {
			t.Fatalf("with the version that is gone: %v (%q)", err, sandbox.ReasonOf(err))
		}
	}
	if got := storedInstance(t, h, inst.ID).Version; got != "8.4.13" || h.sup.startCalls != before {
		t.Fatalf("stored %s, %d starts", got, h.sup.startCalls-before)
	}
	res, err := h.mgr.Up(ctx, UpOptions{Name: "shop", Engine: "mysql@8.4"})
	if err != nil || res.Instance.Version != "8.4.13.1" {
		t.Errorf("with the series: %s, %v", res.Instance.Version, err)
	}

	// The same for a folder whose server was replaced.
	dir := filepath.Join(h.rootDir, "given")
	writeServer(t, dir, "mysqld", "8.0.47")
	h = newTestHarness(t, nil)
	newSandboxOf(t, h, "mysql", "8.0.46", dir)
	h.mgr.EngineManager = &engine.Manager{Layout: h.mgr.Layout, Offline: true}
	if _, err := h.mgr.Up(ctx, UpOptions{Name: "shop", Engine: "mysql@8.0.46"}); sandbox.ExitCode(err) != sandbox.ExitUsage || !strings.Contains(err.Error(), "8.0.47") {
		t.Errorf("another version in the folder: %v", err)
	}
}
