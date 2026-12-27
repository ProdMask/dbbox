package cli

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

func buildTestZipArchive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		hdr := &zip.FileHeader{
			Name:   name,
			Method: zip.Deflate,
		}
		hdr.SetMode(0o755)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("create zip entry %q: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("write zip entry %q: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func buildTestTarGZArchive(t *testing.T, entries []tarTestEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Mode:     0o755,
			Size:     int64(len(e.body)),
			Linkname: e.linkname,
		}
		if tf != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %q: %v", e.name, err)
		}
		if tf == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("write tar body %q: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

type tarTestEntry struct {
	name     string
	typeflag byte
	body     []byte
	linkname string
}

func sha256HexString(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestShouldUpdateVersion_SemVer(t *testing.T) {
	cases := []struct {
		name     string
		cur      string
		target   string
		explicit bool
		force    bool
		want     bool
	}{
		{"dev_to_release", "0.0.0-dev", "v0.1.0", false, false, true},
		{"unparsed_dev_to_release", "dev", "v0.1.0", false, false, true},
		{"older_to_newer", "v0.1.0", "v0.2.0", false, false, true},
		{"prerelease_to_final", "v0.2.0-rc.1", "v0.2.0", false, false, true},
		{"prerelease_numeric_compare", "v0.2.0-rc.2", "v0.2.0-rc.10", false, false, true},
		{"same_version_no_force", "v0.2.0", "v0.2.0", false, false, false},
		{"same_version_with_force", "v0.2.0", "v0.2.0", false, true, true},
		{"ahead_of_latest_no_downgrade", "v0.3.0", "v0.2.0", false, false, false},
		{"explicit_version_allows_downgrade", "v0.3.0", "v0.2.0", true, false, true},
		{"explicit_version_same_skips", "0.2.0", "v0.2.0", true, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := shouldUpdateVersion(tc.cur, tc.target, tc.explicit, tc.force)
			if got != tc.want {
				t.Fatalf("shouldUpdateVersion(%q, %q, explicit=%v, force=%v) = %v, want %v",
					tc.cur, tc.target, tc.explicit, tc.force, got, tc.want)
			}
		})
	}
}

func TestSelectReleaseAssetAndChecksums(t *testing.T) {
	assets := []githubAsset{
		{Name: "dbbox_0.2.0_Windows_x86_64.zip", BrowserDownloadURL: "https://example.invalid/win.zip"},
		{Name: "dbbox_0.2.0_linux_amd64.tar.gz", BrowserDownloadURL: "https://example.invalid/lin.tar.gz"},
		{Name: "dbbox_0.2.0_Darwin_arm64.tar.gz", BrowserDownloadURL: "https://example.invalid/mac.tar.gz"},
		{Name: "checksums.txt", BrowserDownloadURL: "https://example.invalid/checksums.txt"},
	}

	aWin, ok := selectReleaseAsset(assets, "dbbox", "v0.2.0", "windows", "amd64")
	if !ok || aWin.Name != "dbbox_0.2.0_Windows_x86_64.zip" {
		t.Fatalf("windows/amd64 asset = (%+v, %v)", aWin, ok)
	}
	aLin, ok := selectReleaseAsset(assets, "dbbox", "v0.2.0", "linux", "amd64")
	if !ok || aLin.Name != "dbbox_0.2.0_linux_amd64.tar.gz" {
		t.Fatalf("linux/amd64 asset = (%+v, %v)", aLin, ok)
	}
	aMac, ok := selectReleaseAsset(assets, "dbbox", "v0.2.0", "darwin", "arm64")
	if !ok || aMac.Name != "dbbox_0.2.0_Darwin_arm64.tar.gz" {
		t.Fatalf("darwin/arm64 asset = (%+v, %v)", aMac, ok)
	}

	cs, ok := selectChecksumAsset(assets, aLin.Name)
	if !ok || cs.Name != "checksums.txt" {
		t.Fatalf("checksum asset = (%+v, %v)", cs, ok)
	}

	wantHash := strings.Repeat("a", 64)
	parsed, err := parseExpectedSHA256([]byte(wantHash+"  ./dbbox_0.2.0_linux_amd64.tar.gz\n"), aLin.Name, cs.Name)
	if err != nil || parsed != wantHash {
		t.Fatalf("parseExpectedSHA256 = (%q, %v), want %q", parsed, err, wantHash)
	}
}

func TestCLI_UpdateCheckAndInstallZipAndTarGZ(t *testing.T) {
	winPayload := append([]byte{'M', 'Z'}, []byte("new-dbbox-windows-v0.2.0-binary")...)
	linPayload := append([]byte{0x7f, 'E', 'L', 'F'}, []byte("new-dbbox-linux-v0.2.0-binary")...)

	winZip := buildTestZipArchive(t, map[string][]byte{
		"dbbox.exe": winPayload,
		"README.md": []byte("readme"),
	})
	linTarGZ := buildTestTarGZArchive(t, []tarTestEntry{
		{name: "dbbox_0.2.0_linux_amd64/dbbox", body: linPayload},
		{name: "dbbox_0.2.0_linux_amd64/LICENSE", body: []byte("Apache-2.0")},
	})

	winSHA := sha256HexString(winZip)
	linSHA := sha256HexString(linTarGZ)
	checksumsTxt := fmt.Sprintf("%s  dbbox_0.2.0_windows_amd64.zip\n%s  dbbox_0.2.0_linux_amd64.tar.gz\n", winSHA, linSHA)

	var downloadHits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/ProdMask/dbbox/releases/latest", "/repos/ProdMask/dbbox/releases/tags/v0.2.0":
			rel := githubRelease{
				TagName: "v0.2.0",
				HTMLURL: "https://github.com/ProdMask/dbbox/releases/tag/v0.2.0",
				Assets: []githubAsset{
					{
						Name:               "dbbox_0.2.0_windows_amd64.zip",
						BrowserDownloadURL: srv.URL + "/dl/dbbox_0.2.0_windows_amd64.zip",
						Size:               int64(len(winZip)),
					},
					{
						Name:               "dbbox_0.2.0_linux_amd64.tar.gz",
						BrowserDownloadURL: srv.URL + "/dl/dbbox_0.2.0_linux_amd64.tar.gz",
						Size:               int64(len(linTarGZ)),
					},
					{
						Name:               "checksums.txt",
						BrowserDownloadURL: srv.URL + "/dl/checksums.txt",
						Size:               int64(len(checksumsTxt)),
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rel)
		case "/dl/checksums.txt":
			_, _ = w.Write([]byte(checksumsTxt))
		case "/dl/dbbox_0.2.0_windows_amd64.zip":
			downloadHits.Add(1)
			_, _ = w.Write(winZip)
		case "/dl/dbbox_0.2.0_linux_amd64.tar.gz":
			downloadHits.Add(1)
			_, _ = w.Write(linTarGZ)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. --check --json reports update available without downloading the archive.
	t.Run("check_only_json_zero_archive_downloads", func(t *testing.T) {
		downloadHits.Store(0)
		var out, errBuf bytes.Buffer
		code := Run(context.Background(), []string{"update", "--check", "--json"}, Config{
			AppName: "dbbox",
			Version: "v0.1.0",
			Stdout:  &out,
			Stderr:  &errBuf,
			Getenv:  func(string) string { return "" },
			SelfUpdate: &SelfUpdateConfig{
				Repo:                    "ProdMask/dbbox",
				BinaryName:              "dbbox",
				APIBaseURL:              srv.URL,
				HTTPClient:              srv.Client(),
				GOOS:                    "windows",
				GOARCH:                  "amd64",
				AllowInsecureHTTP:       true,
				SkipManagedInstallCheck: true,
			},
		})
		if code != sandbox.ExitOK {
			t.Fatalf("exit code = %d, stderr=%s", code, errBuf.String())
		}
		if downloadHits.Load() != 0 {
			t.Fatalf("expected 0 archive downloads during --check, got %d", downloadHits.Load())
		}
		var got updateResult
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatalf("parse JSON: %v (%s)", err, out.String())
		}
		if !got.CheckOnly || !got.UpdateNeeded || got.Updated || got.TargetVersion != "v0.2.0" {
			t.Fatalf("unexpected --check result: %+v", got)
		}
	})

	// 2. Windows zip install replaces executable cleanly (also tests alias "self-update").
	t.Run("install_windows_zip_via_alias", func(t *testing.T) {
		downloadHits.Store(0)
		dir := t.TempDir()
		exePath := filepath.Join(dir, "dbbox.exe")
		if err := os.WriteFile(exePath, []byte("MZold-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		code := Run(context.Background(), []string{"self-update", "--json"}, Config{
			AppName: "dbbox",
			Version: "v0.1.0",
			Stdout:  &out,
			Stderr:  &errBuf,
			Getenv:  func(string) string { return "" },
			SelfUpdate: &SelfUpdateConfig{
				Repo:                    "ProdMask/dbbox",
				BinaryName:              "dbbox",
				APIBaseURL:              srv.URL,
				HTTPClient:              srv.Client(),
				GOOS:                    "windows",
				GOARCH:                  "amd64",
				ExecutablePath:          exePath,
				AllowInsecureHTTP:       true,
				SkipManagedInstallCheck: true,
			},
		})
		if code != sandbox.ExitOK {
			t.Fatalf("exit code = %d, stderr=%s", code, errBuf.String())
		}
		if downloadHits.Load() != 1 {
			t.Fatalf("expected 1 archive download, got %d", downloadHits.Load())
		}
		gotBytes, err := os.ReadFile(exePath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotBytes, winPayload) {
			t.Fatalf("replaced binary mismatch: got %q, want %q", string(gotBytes), string(winPayload))
		}
		var res updateResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("decode JSON: %v", err)
		}
		if !res.Updated || res.SHA256 != winSHA || res.TargetVersion != "v0.2.0" {
			t.Fatalf("unexpected update result: %+v", res)
		}
	})

	// 3. Linux tar.gz install with explicit --version 0.2.0 (normalizes missing "v").
	t.Run("install_linux_targz_pinned_version", func(t *testing.T) {
		dir := t.TempDir()
		exePath := filepath.Join(dir, "dbbox")
		if err := os.WriteFile(exePath, []byte("\x7fELFold"), 0o755); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		code := Run(context.Background(), []string{"update", "--version", "0.2.0"}, Config{
			AppName: "dbbox",
			Version: "0.0.0-dev",
			Stdout:  &out,
			Stderr:  &errBuf,
			Getenv:  func(string) string { return "" },
			SelfUpdate: &SelfUpdateConfig{
				Repo:                    "ProdMask/dbbox",
				BinaryName:              "dbbox",
				APIBaseURL:              srv.URL,
				HTTPClient:              srv.Client(),
				GOOS:                    "linux",
				GOARCH:                  "amd64",
				ExecutablePath:          exePath,
				AllowInsecureHTTP:       true,
				SkipManagedInstallCheck: true,
			},
		})
		if code != sandbox.ExitOK {
			t.Fatalf("exit code = %d, stderr=%s", code, errBuf.String())
		}
		gotBytes, err := os.ReadFile(exePath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotBytes, linPayload) {
			t.Fatalf("replaced binary mismatch: got %q, want %q", string(gotBytes), string(linPayload))
		}
		if !strings.Contains(out.String(), "Updated dbbox: 0.0.0-dev -> v0.2.0") {
			t.Fatalf("unexpected stdout: %s", out.String())
		}
	})

	// 4. Already up to date skips download unless --force is supplied.
	t.Run("already_up_to_date_skips_download", func(t *testing.T) {
		downloadHits.Store(0)
		var out, errBuf bytes.Buffer
		code := Run(context.Background(), []string{"update"}, Config{
			AppName: "dbbox",
			Version: "v0.2.0",
			Stdout:  &out,
			Stderr:  &errBuf,
			Getenv:  func(string) string { return "" },
			SelfUpdate: &SelfUpdateConfig{
				Repo:                    "ProdMask/dbbox",
				BinaryName:              "dbbox",
				APIBaseURL:              srv.URL,
				HTTPClient:              srv.Client(),
				GOOS:                    "linux",
				GOARCH:                  "amd64",
				AllowInsecureHTTP:       true,
				SkipManagedInstallCheck: true,
			},
		})
		if code != sandbox.ExitOK {
			t.Fatalf("exit code = %d, stderr=%s", code, errBuf.String())
		}
		if downloadHits.Load() != 0 {
			t.Fatalf("expected 0 downloads when up to date, got %d", downloadHits.Load())
		}
		if !strings.Contains(out.String(), "already up to date") {
			t.Fatalf("unexpected stdout: %s", out.String())
		}
	})
}

func TestCLI_UpdateSecurityFailClosed(t *testing.T) {
	// 1. Checksum mismatch fails closed with ExitIntegrity (5) and preserves original binary.
	t.Run("sha256_mismatch_preserves_binary", func(t *testing.T) {
		linTarGZ := buildTestTarGZArchive(t, []tarTestEntry{
			{name: "dbbox", body: append([]byte{0x7f, 'E', 'L', 'F'}, []byte("tampered")...)},
		})
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/repos/ProdMask/dbbox/releases/latest":
				_ = json.NewEncoder(w).Encode(githubRelease{
					TagName: "v0.2.0",
					Assets: []githubAsset{
						{Name: "dbbox_0.2.0_linux_amd64.tar.gz", BrowserDownloadURL: srv.URL + "/dl/app.tar.gz"},
						{Name: "checksums.txt", BrowserDownloadURL: srv.URL + "/dl/checksums.txt"},
					},
				})
			case "/dl/checksums.txt":
				_, _ = w.Write([]byte(strings.Repeat("f", 64) + "  dbbox_0.2.0_linux_amd64.tar.gz\n"))
			case "/dl/app.tar.gz":
				_, _ = w.Write(linTarGZ)
			}
		}))
		defer srv.Close()

		dir := t.TempDir()
		exePath := filepath.Join(dir, "dbbox")
		orig := []byte("\x7fELForiginal-binary")
		if err := os.WriteFile(exePath, orig, 0o755); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		code := Run(context.Background(), []string{"update"}, Config{
			AppName: "dbbox",
			Version: "v0.1.0",
			Stdout:  &out,
			Stderr:  &errBuf,
			Getenv:  func(string) string { return "" },
			SelfUpdate: &SelfUpdateConfig{
				Repo:                    "ProdMask/dbbox",
				BinaryName:              "dbbox",
				APIBaseURL:              srv.URL,
				HTTPClient:              srv.Client(),
				GOOS:                    "linux",
				GOARCH:                  "amd64",
				ExecutablePath:          exePath,
				AllowInsecureHTTP:       true,
				SkipManagedInstallCheck: true,
			},
		})
		if code != sandbox.ExitIntegrity {
			t.Fatalf("expected ExitIntegrity (5), got %d (stderr=%s)", code, errBuf.String())
		}
		after, _ := os.ReadFile(exePath)
		if !bytes.Equal(after, orig) {
			t.Fatalf("original binary was modified on checksum mismatch")
		}
	})

	// 2. Missing checksums file fails closed with ExitIntegrity (5).
	t.Run("missing_checksums_asset_fails_closed", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v0.2.0",
				Assets: []githubAsset{
					{Name: "dbbox_0.2.0_linux_amd64.tar.gz", BrowserDownloadURL: srv.URL + "/dl/app.tar.gz"},
				},
			})
		}))
		defer srv.Close()

		var out, errBuf bytes.Buffer
		code := Run(context.Background(), []string{"update"}, Config{
			AppName: "dbbox",
			Version: "v0.1.0",
			Stdout:  &out,
			Stderr:  &errBuf,
			Getenv:  func(string) string { return "" },
			SelfUpdate: &SelfUpdateConfig{
				Repo:                    "ProdMask/dbbox",
				BinaryName:              "dbbox",
				APIBaseURL:              srv.URL,
				HTTPClient:              srv.Client(),
				GOOS:                    "linux",
				GOARCH:                  "amd64",
				AllowInsecureHTTP:       true,
				SkipManagedInstallCheck: true,
			},
		})
		if code != sandbox.ExitIntegrity {
			t.Fatalf("expected ExitIntegrity (5), got %d (stderr=%s)", code, errBuf.String())
		}
	})

	// 3. Path traversal and bad magic bytes inside verified archive are rejected.
	t.Run("path_traversal_and_bad_magic_rejected", func(t *testing.T) {
		traversalTar := buildTestTarGZArchive(t, []tarTestEntry{
			{name: "../escape", body: []byte("bad")},
			{name: "dbbox", body: append([]byte{0x7f, 'E', 'L', 'F'}, []byte("ok")...)},
		})
		if _, err := extractBinaryFromReleaseArchive(traversalTar, "dbbox.tar.gz", "dbbox", "linux"); sandbox.ExitCode(err) != sandbox.ExitIntegrity {
			t.Fatalf("expected ExitIntegrity for path traversal, got %d (%v)", sandbox.ExitCode(err), err)
		}

		symlinkTar := buildTestTarGZArchive(t, []tarTestEntry{
			{name: "dbbox", typeflag: tar.TypeSymlink, linkname: "/bin/sh"},
		})
		if _, err := extractBinaryFromReleaseArchive(symlinkTar, "dbbox.tar.gz", "dbbox", "linux"); sandbox.ExitCode(err) != sandbox.ExitIntegrity {
			t.Fatalf("expected ExitIntegrity for symlink binary, got %d (%v)", sandbox.ExitCode(err), err)
		}

		if err := validateExecutableMagic([]byte("<html>not a binary</html>"), "windows"); sandbox.ExitCode(err) != sandbox.ExitIntegrity {
			t.Fatalf("expected ExitIntegrity for non-PE Windows payload, got %d (%v)", sandbox.ExitCode(err), err)
		}
		if err := validateExecutableMagic([]byte("MZ-wrong-os"), "linux"); sandbox.ExitCode(err) != sandbox.ExitIntegrity {
			t.Fatalf("expected ExitIntegrity for non-ELF Linux payload, got %d (%v)", sandbox.ExitCode(err), err)
		}
		if err := validateExecutableMagic([]byte{0xcf, 0xfa, 0xed, 0xfe, 0x00}, "darwin"); err != nil {
			t.Fatalf("valid Mach-O 64-bit magic rejected: %v", err)
		}
	})

	// 4. Offline mode makes zero HTTP requests.
	t.Run("offline_mode_zero_http", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		var out, errBuf bytes.Buffer
		code := Run(context.Background(), []string{"update"}, Config{
			AppName: "dbbox",
			Version: "v0.1.0",
			Stdout:  &out,
			Stderr:  &errBuf,
			Getenv: func(k string) string {
				if k == "DBBOX_OFFLINE" {
					return "1"
				}
				return ""
			},
			SelfUpdate: &SelfUpdateConfig{
				Repo:              "ProdMask/dbbox",
				BinaryName:        "dbbox",
				APIBaseURL:        srv.URL,
				HTTPClient:        srv.Client(),
				AllowInsecureHTTP: true,
			},
		})
		if code != sandbox.ExitRuntime {
			t.Fatalf("expected ExitRuntime (1), got %d (stderr=%s)", code, errBuf.String())
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 HTTP hits in offline mode, got %d", hits.Load())
		}
	})

	// 5. GITHUB_TOKEN is sent to API host on private asset download, NEVER leaked to redirected CDN host.
	t.Run("token_stripped_on_cross_host_redirect", func(t *testing.T) {
		linPayload := append([]byte{0x7f, 'E', 'L', 'F'}, []byte("private-release-bin")...)
		linTarGZ := buildTestTarGZArchive(t, []tarTestEntry{{name: "dbbox", body: linPayload}})
		linSHA := sha256HexString(linTarGZ)
		checksums := []byte(linSHA + "  dbbox_0.2.0_linux_amd64.tar.gz\n")

		var leakedAuth atomic.Bool
		cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				leakedAuth.Store(true)
			}
			switch r.URL.Path {
			case "/signed/checksums.txt":
				_, _ = w.Write(checksums)
			case "/signed/app.tar.gz":
				_, _ = w.Write(linTarGZ)
			default:
				http.NotFound(w, r)
			}
		}))
		defer cdnSrv.Close()

		var apiAuthSeen atomic.Int32
		var apiSrv *httptest.Server
		apiSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "Bearer secret-gh-token" {
				apiAuthSeen.Add(1)
			}
			switch r.URL.Path {
			case "/repos/ProdMask/dbbox/releases/latest":
				_ = json.NewEncoder(w).Encode(githubRelease{
					TagName: "v0.2.0",
					Assets: []githubAsset{
						{
							Name:               "dbbox_0.2.0_linux_amd64.tar.gz",
							URL:                apiSrv.URL + "/repos/ProdMask/dbbox/releases/assets/101",
							BrowserDownloadURL: cdnSrv.URL + "/signed/app.tar.gz",
						},
						{
							Name:               "checksums.txt",
							URL:                apiSrv.URL + "/repos/ProdMask/dbbox/releases/assets/102",
							BrowserDownloadURL: cdnSrv.URL + "/signed/checksums.txt",
						},
					},
				})
			case "/repos/ProdMask/dbbox/releases/assets/101":
				http.Redirect(w, r, cdnSrv.URL+"/signed/app.tar.gz", http.StatusFound)
			case "/repos/ProdMask/dbbox/releases/assets/102":
				http.Redirect(w, r, cdnSrv.URL+"/signed/checksums.txt", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer apiSrv.Close()

		dir := t.TempDir()
		exePath := filepath.Join(dir, "dbbox")
		if err := os.WriteFile(exePath, []byte("\x7fELFold"), 0o755); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		code := Run(context.Background(), []string{"update"}, Config{
			AppName: "dbbox",
			Version: "v0.1.0",
			Stdout:  &out,
			Stderr:  &errBuf,
			Getenv: func(k string) string {
				if k == "GITHUB_TOKEN" {
					return "secret-gh-token"
				}
				return ""
			},
			SelfUpdate: &SelfUpdateConfig{
				Repo:                    "ProdMask/dbbox",
				BinaryName:              "dbbox",
				APIBaseURL:              apiSrv.URL,
				HTTPClient:              apiSrv.Client(),
				GOOS:                    "linux",
				GOARCH:                  "amd64",
				ExecutablePath:          exePath,
				AllowInsecureHTTP:       true,
				SkipManagedInstallCheck: true,
			},
		})
		if code != sandbox.ExitOK {
			t.Fatalf("exit code = %d, stderr=%s", code, errBuf.String())
		}
		if apiAuthSeen.Load() < 3 {
			t.Fatalf("expected Authorization on API release + 2 asset API calls, saw %d", apiAuthSeen.Load())
		}
		if leakedAuth.Load() {
			t.Fatal("Authorization header leaked across host redirect to CDN server")
		}
	})

	// 6. Embedder isolation, invalid --version, insecure HTTP refusal, and managed-install hints.
	t.Run("embedder_isolation_and_guards", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := Run(context.Background(), []string{"sandbox", "update"}, Config{
			AppName: "prodmask",
			Version: "v1.0.0",
			Stdout:  &out,
			Stderr:  &errBuf,
		})
		if code != sandbox.ExitUsage {
			t.Fatalf("embedded sandbox update: expected ExitUsage (2), got %d (%s)", code, errBuf.String())
		}

		out.Reset()
		errBuf.Reset()
		code = Run(context.Background(), []string{"sandbox", "help"}, Config{
			AppName: "prodmask",
			Version: "v1.0.0",
			Stdout:  &out,
			Stderr:  &errBuf,
			SelfUpdate: &SelfUpdateConfig{
				Repo: "ProdMask/dbbox",
			},
		})
		if code != sandbox.ExitOK {
			t.Fatalf("sandbox help failed: %d", code)
		}
		if strings.Contains(out.String(), "  update ") {
			t.Fatalf("embedded sandbox help must not advertise self-update:\n%s", out.String())
		}

		out.Reset()
		errBuf.Reset()
		code = Run(context.Background(), []string{"update", "--version", "../etc/passwd"}, Config{
			AppName:    "dbbox",
			Version:    "v0.1.0",
			Stdout:     &out,
			Stderr:     &errBuf,
			Getenv:     func(string) string { return "" },
			SelfUpdate: &SelfUpdateConfig{Repo: "ProdMask/dbbox"},
		})
		if code != sandbox.ExitUsage {
			t.Fatalf("invalid --version: expected ExitUsage (2), got %d (%s)", code, errBuf.String())
		}

		if err := validateUpdateURL("http://insecure.example.com/dbbox.tar.gz", false); sandbox.ExitCode(err) != sandbox.ExitIntegrity {
			t.Fatalf("expected ExitIntegrity for http:// URL, got %d (%v)", sandbox.ExitCode(err), err)
		}

		if mgr, hint, imm := detectManagedInstall("/opt/homebrew/Cellar/dbbox/0.1.0/bin/dbbox", "dbbox"); mgr != "Homebrew" || !strings.Contains(hint, "brew upgrade dbbox") || imm {
			t.Fatalf("Homebrew detection = (%q, %q, %v)", mgr, hint, imm)
		}
		if mgr, hint, imm := detectManagedInstall(`C:\Users\dev\scoop\apps\dbbox\current\dbbox.exe`, "dbbox"); mgr != "Scoop" || !strings.Contains(hint, "scoop update dbbox") || imm {
			t.Fatalf("Scoop detection = (%q, %q, %v)", mgr, hint, imm)
		}
		if mgr, _, imm := detectManagedInstall("/nix/store/abc123-dbbox/bin/dbbox", "dbbox"); mgr != "Nix" || !imm {
			t.Fatalf("Nix detection = (%q, %v)", mgr, imm)
		}
	})
}
