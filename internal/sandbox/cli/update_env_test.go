package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// updateServer offers release v0.2.0 for this platform. refuse decides which
// requests get a 401 or 403 (0 = none).
func updateServer(t *testing.T, refuse func(r *http.Request) int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	asset, archive := "dbbox_0.2.0_"+runtime.GOOS+"_"+runtime.GOARCH+".tar.gz", []byte(nil)
	magic := map[string]string{"windows": "MZ", "linux": "\x7fELF", "darwin": "\xcf\xfa\xed\xfe"}[runtime.GOOS]
	if runtime.GOOS == "windows" {
		asset = strings.TrimSuffix(asset, ".tar.gz") + ".zip"
		archive = buildTestZipArchive(t, map[string][]byte{"dbbox.exe": []byte(magic + " new")})
	} else {
		archive = buildTestTarGZArchive(t, []tarTestEntry{{name: "dbbox", body: []byte(magic + " new")}})
	}
	hits := new(atomic.Int32)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if status := refuse(r); status != 0 {
			w.WriteHeader(status)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases/latest"):
			_ = json.NewEncoder(w).Encode(githubRelease{TagName: "v0.2.0", Assets: []githubAsset{
				{Name: asset, URL: srv.URL + "/api/archive", BrowserDownloadURL: srv.URL + "/dl/archive"},
				{Name: "checksums.txt", URL: srv.URL + "/api/sums", BrowserDownloadURL: srv.URL + "/dl/sums"},
			}})
		case strings.HasSuffix(r.URL.Path, "/archive"):
			_, _ = w.Write(archive)
		case strings.HasSuffix(r.URL.Path, "/sums"):
			_, _ = w.Write([]byte(sha256HexString(archive) + "  " + asset + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, hits
}

func runUpdateWith(srv *httptest.Server, exe string, env map[string]string, args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = Run(context.Background(), append([]string{"update"}, args...), Config{
		Version: "v0.1.0", Stdout: &out, Stderr: &errb,
		Getenv: func(k string) string { return env[k] },
		SelfUpdate: &SelfUpdateConfig{
			Repo: "ProdMask/dbbox", BinaryName: "dbbox", APIBaseURL: srv.URL,
			AllowInsecureHTTP: true, SkipManagedInstallCheck: true, ExecutablePath: exe,
		},
	})
	return code, out.String(), errb.String()
}

func oldProgram(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "dbbox")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	return exe
}

func TestUpdate_OfflineHasOneRule(t *testing.T) {
	srv, hits := updateServer(t, func(*http.Request) int { return 0 })
	for _, value := range []string{"1", "on", "enabled"} {
		if code, _, stderr := runUpdateWith(srv, oldProgram(t), map[string]string{"DBBOX_OFFLINE": value}); code == 0 || !strings.Contains(stderr, "offline") {
			t.Errorf("DBBOX_OFFLINE=%s: exit %d, %s", value, code, stderr)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests while offline", hits.Load())
	}
	if code, _, stderr := runUpdateWith(srv, oldProgram(t), map[string]string{"DBBOX_OFFLINE": "off"}); code != 0 {
		t.Errorf("DBBOX_OFFLINE=off: exit %d, %s", code, stderr)
	}
}

func TestUpdate_WorksWithARefusedToken(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		srv, _ := updateServer(t, func(r *http.Request) int {
			if r.Header.Get("Authorization") != "" {
				return status
			}
			return 0
		})
		exe := oldProgram(t)
		code, _, stderr := runUpdateWith(srv, exe, map[string]string{"GITHUB_TOKEN": "expired"})
		if body, _ := os.ReadFile(exe); code != 0 || !strings.HasSuffix(string(body), " new") {
			t.Errorf("HTTP %d: exit %d, program %q, %s", status, code, body, stderr)
		}
	}

	srv, hits := updateServer(t, func(*http.Request) int { return http.StatusUnauthorized })
	code, _, stderr := runUpdateWith(srv, oldProgram(t), map[string]string{"GH_TOKEN": "expired"})
	if code == 0 || hits.Load() != 2 || !strings.Contains(stderr, "unset") {
		t.Errorf("refused with and without token: exit %d, %d requests, %s", code, hits.Load(), stderr)
	}
}

func TestUpdate_RemovesFilesOfEarlierUpdates(t *testing.T) {
	srv, _ := updateServer(t, func(*http.Request) int { return 0 })
	exe := oldProgram(t)
	dir, base := filepath.Dir(exe), filepath.Base(exe)
	write := func(name string, age time.Duration) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		when := time.Now().Add(-age)
		if err := os.Chtimes(p, when, when); err != nil {
			t.Fatal(err)
		}
		return p
	}
	gone := []string{
		write(base+".old", 0),
		write(base+".old-1806676e", 0),
		write("."+base+".update-0123456789ab", 24*time.Hour),
	}
	stay := []string{
		write("."+base+".update-ba9876543210", 0), // another update runs right now
		write(base+".old-backup", 24*time.Hour),
		write("other"+base+".old", 24*time.Hour),
	}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }

	if code, _, stderr := runUpdateWith(srv, exe, nil, "--check"); code != 0 || !exists(gone[0]) {
		t.Fatalf("--check must not change anything: exit %d, %s", code, stderr)
	}
	if code, _, stderr := runUpdateWith(srv, exe, nil); code != 0 {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	for _, p := range gone {
		if exists(p) {
			t.Errorf("%s is still there", filepath.Base(p))
		}
	}
	for _, p := range stay {
		if !exists(p) {
			t.Errorf("%s was deleted", filepath.Base(p))
		}
	}
}
