package engine

import (
	"bytes"
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// systemServer installs a mock server and makes it the only one that system
// discovery finds, for specs that match its version.
func systemServer(t *testing.T, m *Manager, family, version string) string {
	t.Helper()
	dir := t.TempDir()
	name, line := "mysqld", "mysqld  Ver "+version+" for Linux on x86_64"
	if family == "mariadb" {
		name, line = "mariadbd", "mariadbd  Ver "+version+"-MariaDB for Linux on x86_64"
	}
	installMockBinary(t, filepath.Join(dir, "bin", exeName(name)), line)
	m.detectSystemHook = func(_ Driver, spec sandbox.EngineSpec) (string, bool) {
		return dir, spec.Family == family && versionMatchesSpec(version, spec.Version)
	}
	return dir
}

func TestResolve_PrefersThePinnedDownload(t *testing.T) {
	archive := mockEngineZip(t)
	var hits atomic.Int32
	m := newMockManager(t, archive, serveArchive(archive, &hits))
	dir := systemServer(t, m, "mysql", "8.4.2")

	offline := *m
	offline.Offline = true
	if res, err := offline.Resolve(context.Background(), mysql84, ""); err != nil || res.Source != "system" || res.BaseDir != dir {
		t.Fatalf("offline with an empty cache: %+v, %v; want the installed server", res, err)
	}
	if res, err := m.Resolve(context.Background(), mysql84, ""); err != nil || res.Source != "downloaded" || res.Spec.Version != "8.4.4" {
		t.Fatalf("online: %+v, %v; want the pinned download", res, err)
	}
	if res, err := offline.Resolve(context.Background(), mysql84, ""); err != nil || res.Source != "cache" {
		t.Fatalf("offline with a filled cache: %+v, %v; want the cache", res, err)
	}
	// A version that dbbox has no archive for.
	if res, err := m.Resolve(context.Background(), sandbox.EngineSpec{Family: "mysql", Version: "8.4.2"}, ""); err != nil || res.Source != "system" {
		t.Fatalf("mysql@8.4.2: %+v, %v; want the installed server", res, err)
	}
	if hits.Load() != 1 {
		t.Fatalf("%d downloads, want 1", hits.Load())
	}
}

func TestResolve_SaysThatANewerEngineIsAvailable(t *testing.T) {
	archive := mockEngineZip(t)
	var hits atomic.Int32
	m := newMockManager(t, archive, serveArchive(archive, &hits))
	if _, err := m.Install(context.Background(), mysql84); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	m.Progress = &out
	if _, err := m.Resolve(context.Background(), mysql84, ""); err != nil || out.Len() != 0 {
		t.Fatalf("%v, %q; want no line for the pinned version", err, out.String())
	}
	platform := runtime.GOOS + "/" + runtime.GOARCH
	entry := m.Manifest.Engines["mysql@8.4"].Platforms[platform]
	entry.Version = "8.4.14"
	m.Manifest.Engines["mysql@8.4"].Platforms[platform] = entry
	res, err := m.Resolve(context.Background(), mysql84, "")
	if err != nil || res.Spec.Version != "8.4.4" {
		t.Fatalf("%+v, %v; want the cached engine", res, err)
	}
	if want := "mysql 8.4.14 is available, 'engine install mysql@8.4' downloads it\n"; out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}

func TestResolve_NamesTheInstalledServerOfAnotherSeries(t *testing.T) {
	m := &Manager{Layout: testLayout(t), Manifest: &Manifest{Engines: map[string]EngineSeries{"mariadb@11.8": {
		Family: "mariadb", Series: "11.8", DefaultVersion: "11.8.10",
		Platforms: map[string]ManifestEntry{runtime.GOOS + "/" + runtime.GOARCH: {SystemOnly: true, Remediation: "install it"}},
	}}}}
	dir := systemServer(t, m, "mariadb", "10.11.13")
	_, err := m.Resolve(context.Background(), sandbox.EngineSpec{Family: "mariadb", Version: "11.8"}, "")
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"mariadb@10.11.13", dir, "--engine mariadb@10.11;"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q is missing in: %v", want, err)
		}
	}

	systemServer(t, m, "mariadb", "10.6.18")
	_, err = m.Resolve(context.Background(), sandbox.EngineSpec{Family: "mariadb", Version: "11.8"}, "")
	if err == nil || !strings.Contains(err.Error(), "mariadb@10.6.18") || strings.Contains(err.Error(), "--engine mariadb") {
		t.Errorf("unsupported series: %v", err)
	}
}

func TestRepairCached(t *testing.T) {
	ctx := context.Background()
	archive := mockEngineZip(t)
	var hits atomic.Int32
	m := newMockManager(t, archive, serveArchive(archive, &hits))
	exact := sandbox.EngineSpec{Family: "mysql", Version: "8.4.4"}
	if err := m.RepairCached(ctx, exact); err != nil || hits.Load() != 0 {
		t.Fatalf("not in the cache: %v, %d downloads", err, hits.Load())
	}
	if _, err := m.Install(ctx, mysql84); err != nil {
		t.Fatal(err)
	}
	if err := m.RepairCached(ctx, exact); err != nil || hits.Load() != 1 {
		t.Fatalf("complete: %v, %d downloads", err, hits.Load())
	}
	file := filepath.Join(engineDirOf(m), "share", "english", "errmsg.sys")
	if err := sandbox.RemoveWithRetry(file); err != nil {
		t.Fatal(err)
	}
	offline := *m
	offline.Offline = true
	if err := offline.RepairCached(ctx, exact); err == nil || !strings.Contains(err.Error(), "errmsg.sys is missing") {
		t.Fatalf("offline: %v", err)
	}
	if err := m.RepairCached(ctx, exact); err != nil || hits.Load() != 2 || !isRegularFile(file) {
		t.Fatalf("damaged: %v, %d downloads", err, hits.Load())
	}
}
