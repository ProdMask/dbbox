package engine

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

var mysql84 = sandbox.EngineSpec{Family: "mysql", Version: "8.4"}

func exeName(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

// mockEngineZip is a small archive with the layout of the vendor's.
func mockEngineZip(t *testing.T, extra ...archiveEntry) []byte {
	t.Helper()
	bin, err := os.ReadFile(buildMockVersionBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	return writeZipFile(t, filepath.Join(t.TempDir(), "engine.zip"), append([]archiveEntry{
		{Name: "mysql-8.4.4/bin/" + exeName("mysqld"), Body: bin, Mode: 0o755},
		{Name: "mysql-8.4.4/bin/" + exeName("mysql"), Body: bin, Mode: 0o755},
		{Name: "mysql-8.4.4/share/english/errmsg.sys", Body: []byte("messages")},
	}, extra...))
}

// newMockManager pins mysql@8.4 for this machine to archive, served by handler.
func newMockManager(t *testing.T, archive []byte, handler http.HandlerFunc) *Manager {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &Manager{
		Layout: testLayout(t),
		Manifest: &Manifest{Engines: map[string]EngineSeries{"mysql@8.4": {
			Family: "mysql", Series: "8.4", DefaultVersion: "8.4.4",
			Platforms: map[string]ManifestEntry{runtime.GOOS + "/" + runtime.GOARCH: {
				Version: "8.4.4", URL: srv.URL + "/mysql-8.4.4.zip", Format: "zip",
				SHA256: sha256Hex(archive), SizeBytes: int64(len(archive)),
			}},
		}}},
		detectSystemHook: func(Driver, sandbox.EngineSpec) (string, bool) { return "", false },
	}
}

func serveArchive(archive []byte, hits *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(archive))
	}
}

func engineDirOf(m *Manager) string {
	return filepath.Join(m.Layout.EnginesDir(), EngineCacheKey("mysql", "8.4.4", runtime.GOOS, runtime.GOARCH))
}

func TestInstall_WorksWhileAnotherProgramReadsTheNewFiles(t *testing.T) {
	archive := mockEngineZip(t)
	var hits atomic.Int32
	m := newMockManager(t, archive, serveArchive(archive, &hits))

	done := make(chan struct{})
	opened := make(chan bool, 1)
	go func() {
		for {
			found, _ := filepath.Glob(filepath.Join(m.Layout.EnginesDir(), "*", "share", "english", "errmsg.sys"))
			if len(found) > 0 {
				if f, err := os.Open(found[0]); err == nil {
					<-done
					_ = f.Close()
					opened <- true
					return
				}
			}
			select {
			case <-done:
				opened <- false
				return
			default:
			}
		}
	}()
	_, err := m.Resolve(context.Background(), mysql84, "")
	close(done)
	if err != nil {
		t.Fatal(err)
	}
	if !<-opened {
		t.Skip("install was faster than the reader")
	}
}

func TestInstall_ReplacesAnUnfinishedFolder(t *testing.T) {
	archive := mockEngineZip(t)
	var hits atomic.Int32
	m := newMockManager(t, archive, serveArchive(archive, &hits))
	junk := filepath.Join(engineDirOf(m), "bin", "half-written")
	if err := os.MkdirAll(filepath.Dir(junk), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(junk, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Resolve(context.Background(), mysql84, ""); err != nil {
		t.Fatal(err)
	}
	if isRegularFile(junk) {
		t.Fatal("file of the unfinished install is still there")
	}
}

func TestInstall_RemovesTheFolderWhenUnpackingFails(t *testing.T) {
	archive := mockEngineZip(t, archiveEntry{Name: "mysql-8.4.4/../../evil", Body: []byte("x")})
	var hits atomic.Int32
	m := newMockManager(t, archive, serveArchive(archive, &hits))
	if _, err := m.Resolve(context.Background(), mysql84, ""); err == nil {
		t.Fatal("expected an error")
	}
	if left, _ := os.ReadDir(m.Layout.EnginesDir()); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

func TestInstall_KeepsTheEngineWhenItDoesNotStart(t *testing.T) {
	archive := mockEngineZip(t)
	var hits atomic.Int32
	m := newMockManager(t, archive, serveArchive(archive, &hits))
	fail := filepath.Join(t.TempDir(), "fail")
	if err := os.WriteFile(fail, []byte("cannot start here"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DBBOX_MOCK_FAIL", fail)

	for try := 1; try <= 2; try++ {
		if _, err := m.Resolve(context.Background(), mysql84, ""); err == nil || !strings.Contains(err.Error(), "cannot start here") {
			t.Fatalf("try %d: got %v, want the start error", try, err)
		}
	}
	if err := os.Remove(fail); err != nil {
		t.Fatal(err)
	}
	res, err := m.Resolve(context.Background(), mysql84, "")
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 || res.Source != "cache" {
		t.Fatalf("%d downloads, source %q; want one download and the kept engine", hits.Load(), res.Source)
	}

	// Once it ran, later uses do not start it again.
	if err := os.WriteFile(fail, []byte("cannot start here"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Resolve(context.Background(), mysql84, ""); err != nil {
		t.Fatalf("checked engine was started again: %v", err)
	}
}

func TestProbe_SaysThatTheProgramDidNotAnswer(t *testing.T) {
	old := versionProbeTimeout
	versionProbeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { versionProbeTimeout = old })
	t.Setenv("DBBOX_MOCK_SLEEP", "10s")

	_, err := probeBinaryVersion(context.Background(), buildMockVersionBinary(t))
	if err == nil || !strings.Contains(err.Error(), "did not answer within 300ms") || !strings.Contains(err.Error(), "virus scanner") {
		t.Fatalf("got %v", err)
	}
	if old < 30*time.Second {
		t.Fatalf("time limit is %s, too short for a first start", old)
	}
}

func TestDamagedEngine(t *testing.T) {
	ctx := context.Background()
	remove := func(t *testing.T, p string) {
		t.Helper()
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	setup := func(t *testing.T) (*Manager, *atomic.Int32, string) {
		archive := mockEngineZip(t)
		var hits atomic.Int32
		m := newMockManager(t, archive, serveArchive(archive, &hits))
		if _, err := m.Install(ctx, mysql84); err != nil {
			t.Fatal(err)
		}
		if _, err := m.VerifyCached(context.Background()); err != nil {
			t.Fatalf("fresh engine: %v", err)
		}
		return m, &hits, filepath.Join(engineDirOf(m), "share", "english", "errmsg.sys")
	}

	t.Run("missing file", func(t *testing.T) {
		m, hits, file := setup(t)
		remove(t, file)
		if _, err := m.VerifyCached(context.Background()); sandbox.ExitCode(err) != sandbox.ExitIntegrity ||
			!strings.Contains(err.Error(), "share/english/errmsg.sys is missing") || !strings.Contains(err.Error(), "engine install") {
			t.Fatalf("verify: %v", err)
		}
		offline := *m
		offline.Offline = true
		if _, err := offline.Resolve(ctx, mysql84, ""); err == nil || !strings.Contains(err.Error(), "errmsg.sys is missing") {
			t.Fatalf("offline: %v", err)
		}
		res, err := m.Resolve(ctx, mysql84, "")
		if err != nil || res.Source != "downloaded" || hits.Load() != 2 || !isRegularFile(file) {
			t.Fatalf("resolve: %+v, %v, %d downloads", res, err, hits.Load())
		}
	})

	t.Run("changed file of the same size", func(t *testing.T) {
		m, hits, file := setup(t)
		if err := os.WriteFile(file, []byte("MESSAGES"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := m.VerifyCached(context.Background()); err == nil || !strings.Contains(err.Error(), "errmsg.sys has changed") {
			t.Fatalf("verify: %v", err)
		}
		if res, err := m.Install(ctx, mysql84); err != nil || res.Source != "downloaded" || hits.Load() != 2 {
			t.Fatalf("install: %+v, %v, %d downloads", res, err, hits.Load())
		}
		if _, err := m.VerifyCached(context.Background()); err != nil {
			t.Fatalf("after repair: %v", err)
		}
	})

	t.Run("no file list", func(t *testing.T) {
		m, hits, _ := setup(t)
		marker, _ := readMarker(engineDirOf(m))
		marker.Files = nil
		if err := writeMarker(engineDirOf(m), marker); err != nil {
			t.Fatal(err)
		}
		if res, err := m.Resolve(ctx, mysql84, ""); err != nil || res.Source != "cache" {
			t.Fatalf("resolve: %+v, %v", res, err)
		}
		if _, err := m.VerifyCached(context.Background()); err == nil || !strings.Contains(err.Error(), "file list") {
			t.Fatalf("verify: %v", err)
		}
		if _, err := m.Install(ctx, mysql84); err != nil || hits.Load() != 2 {
			t.Fatalf("install: %v, %d downloads", err, hits.Load())
		}
	})
}

func TestVerify_EndsWhenItIsCancelled(t *testing.T) {
	archive := mockEngineZip(t)
	m := newMockManager(t, archive, serveArchive(archive, new(atomic.Int32)))
	if _, err := m.Install(context.Background(), mysql84); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := m.VerifyCached(ctx); !errors.Is(err, context.Canceled) || sandbox.ExitCode(err) != sandbox.ExitRuntime {
		t.Errorf("exit %d, %v", sandbox.ExitCode(err), err)
	}
}
