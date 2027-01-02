package engine

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/ulikunitz/xz"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func intPtr(v int) *int { return &v }

// --- Compiled cross-platform mock server helper binary ---

var (
	mockBinOnce sync.Once
	mockBinPath string
	mockBinErr  error
)

// buildMockVersionBinary compiles a tiny standalone Go executable once per
// test process. When executed with --version it reads an adjacent "<exe>.ver"
// file (or prints a default MySQL version line if absent). The file named by
// DBBOX_MOCK_FAIL makes it fail with that text, DBBOX_MOCK_SLEEP makes it slow.
func buildMockVersionBinary(t *testing.T) string {
	t.Helper()
	mockBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "dbbox-engine-mock-*")
		if err != nil {
			mockBinErr = err
			return
		}
		src := `package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	if data, err := os.ReadFile(os.Getenv("DBBOX_MOCK_FAIL")); err == nil {
		fmt.Fprintln(os.Stderr, string(data))
		os.Exit(1)
	}
	if d, err := time.ParseDuration(os.Getenv("DBBOX_MOCK_SLEEP")); err == nil {
		time.Sleep(d)
	}
	exe, _ := os.Executable()
	if data, err := os.ReadFile(exe + ".ver"); err == nil {
		txt := strings.TrimSpace(string(data))
		if strings.HasPrefix(txt, "EXIT:") {
			fmt.Fprintln(os.Stderr, strings.TrimPrefix(txt, "EXIT:"))
			os.Exit(1)
		}
		fmt.Println(txt)
		return
	}
	fmt.Println("mysqld  Ver 8.4.4 for Linux on x86_64 (MySQL Community Server - GPL)")
}
`
		srcPath := filepath.Join(dir, "main.go")
		if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
			mockBinErr = err
			return
		}
		outName := "mockdb"
		if runtime.GOOS == "windows" {
			outName += ".exe"
		}
		outPath := filepath.Join(dir, outName)
		cmd := exec.Command("go", "build", "-o", outPath, srcPath)
		cmd.Env = append(os.Environ(), "GOPROXY=off")
		if out, err := cmd.CombinedOutput(); err != nil {
			mockBinErr = fmt.Errorf("build mock helper: %w: %s", err, string(out))
			return
		}
		mockBinPath = outPath
	})
	if mockBinErr != nil {
		t.Fatalf("failed to build mock engine binary: %v", mockBinErr)
	}
	return mockBinPath
}

func installMockBinary(t *testing.T, dstPath, versionLine string) {
	t.Helper()
	src := buildMockVersionBinary(t)
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		t.Fatalf("mkdir %q: %v", filepath.Dir(dstPath), err)
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read mock binary: %v", err)
	}
	if err := os.WriteFile(dstPath, raw, 0o755); err != nil {
		t.Fatalf("write mock binary %q: %v", dstPath, err)
	}
	if versionLine != "" {
		if err := os.WriteFile(dstPath+".ver", []byte(versionLine+"\n"), 0o644); err != nil {
			t.Fatalf("write mock version sidecar: %v", err)
		}
	}
}

func testLayout(t *testing.T) sandbox.Layout {
	t.Helper()
	root := t.TempDir()
	return sandbox.Layout{
		CacheDir:   filepath.Join(root, "cache"),
		StateDir:   filepath.Join(root, "state"),
		RuntimeDir: filepath.Join(root, "run"),
	}
}

func testCreds() sandbox.Credentials {
	return sandbox.Credentials{
		SchemaVersion: 1,
		AdminUser:     "dbbox_admin",
		AdminPassword: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		RWUser:        "dbbox_rw",
		RWPassword:    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		ROUser:        "dbbox_ro",
		ROPassword:    "cccccccccccccccccccccccccccccccc",
	}
}

// --- Archive helpers for tar.gz, tar.xz, and zip tests ---

type archiveEntry struct {
	Name     string
	Typeflag byte // tar.TypeReg, tar.TypeDir, tar.TypeSymlink, tar.TypeLink
	Body     []byte
	Linkname string
	Mode     int64
}

func writeTarBytes(t *testing.T, entries []archiveEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		tf := e.Typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := e.Mode
		if mode == 0 {
			if tf == tar.TypeDir {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		hdr := &tar.Header{
			Name:     e.Name,
			Typeflag: tf,
			Mode:     mode,
			Size:     int64(len(e.Body)),
			Linkname: e.Linkname,
		}
		if tf == tar.TypeSymlink || tf == tar.TypeLink || tf == tar.TypeDir {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %q: %v", e.Name, err)
		}
		if tf == tar.TypeReg && len(e.Body) > 0 {
			if _, err := tw.Write(e.Body); err != nil {
				t.Fatalf("write tar body %q: %v", e.Name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return buf.Bytes()
}

func writeTarGZFile(t *testing.T, path string, entries []archiveEntry) []byte {
	t.Helper()
	tarData := writeTarBytes(t, entries)
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(tarData); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	if err := os.WriteFile(path, gzBuf.Bytes(), 0o644); err != nil {
		t.Fatalf("write %q: %v", path, err)
	}
	return gzBuf.Bytes()
}

func writeTarXZFile(t *testing.T, path string, entries []archiveEntry) []byte {
	t.Helper()
	tarData := writeTarBytes(t, entries)
	var xzBuf bytes.Buffer
	xw, err := xz.NewWriter(&xzBuf)
	if err != nil {
		t.Fatalf("xz writer: %v", err)
	}
	if _, err := xw.Write(tarData); err != nil {
		t.Fatalf("xz write: %v", err)
	}
	if err := xw.Close(); err != nil {
		t.Fatalf("xz close: %v", err)
	}
	if err := os.WriteFile(path, xzBuf.Bytes(), 0o644); err != nil {
		t.Fatalf("write %q: %v", path, err)
	}
	return xzBuf.Bytes()
}

func writeZipFile(t *testing.T, path string, entries []archiveEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:   e.Name,
			Method: zip.Deflate,
		}
		switch e.Typeflag {
		case tar.TypeDir:
			hdr.SetMode(os.ModeDir | 0o755)
		case tar.TypeSymlink:
			hdr.SetMode(os.ModeSymlink | 0o777)
		default:
			mode := os.FileMode(e.Mode)
			if mode == 0 {
				mode = 0o644
			}
			hdr.SetMode(mode)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("create zip header %q: %v", e.Name, err)
		}
		switch e.Typeflag {
		case tar.TypeSymlink:
			if _, err := w.Write([]byte(e.Linkname)); err != nil {
				t.Fatalf("write zip symlink target: %v", err)
			}
		case tar.TypeDir:
		default:
			if _, err := w.Write(e.Body); err != nil {
				t.Fatalf("write zip body %q: %v", e.Name, err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write %q: %v", path, err)
	}
	return buf.Bytes()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// --- 1. Archive Extraction, Containment & Preserved Tree Tests ---

func TestExtractArchive_TarContainmentRejections(t *testing.T) {
	cases := []struct {
		name    string
		entries []archiveEntry
	}{
		{
			name: "zip_slip_dotdot",
			entries: []archiveEntry{
				{Name: "../escape.txt", Body: []byte("owned")},
			},
		},
		{
			name: "nested_dotdot_escape",
			entries: []archiveEntry{
				{Name: "mysql-8.4.4/bin/../../escape.txt", Body: []byte("owned")},
			},
		},
		{
			name: "absolute_path",
			entries: []archiveEntry{
				{Name: "/etc/evil.conf", Body: []byte("owned")},
			},
		},
		{
			name: "windows_drive_path",
			entries: []archiveEntry{
				{Name: `C:\Windows\evil.dll`, Body: []byte("owned")},
			},
		},
		{
			name: "absolute_symlink",
			entries: []archiveEntry{
				{Name: "mysql-8.4.4/bin/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
			},
		},
		{
			name: "relative_escaping_symlink",
			entries: []archiveEntry{
				{Name: "mysql-8.4.4/bin/link", Typeflag: tar.TypeSymlink, Linkname: "../../outside"},
			},
		},
		{
			name: "escaping_symlink_inside_skipped_docs_still_rejected",
			entries: []archiveEntry{
				{Name: "mysql-8.4.4/docs/evil", Typeflag: tar.TypeSymlink, Linkname: "../../../etc/shadow"},
			},
		},
		{
			name: "escaping_hardlink",
			entries: []archiveEntry{
				{Name: "mysql-8.4.4/bin/hl", Typeflag: tar.TypeLink, Linkname: "../../etc/passwd"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			arcPath := filepath.Join(tmp, "evil.tar.gz")
			writeTarGZFile(t, arcPath, tc.entries)
			dest := filepath.Join(tmp, "out")
			if err := os.MkdirAll(dest, 0o755); err != nil {
				t.Fatal(err)
			}

			var createdLinks []string
			err := extractArchive(context.Background(), arcPath, "tar.gz", dest, func(oldname, newname string) error {
				createdLinks = append(createdLinks, newname+"->"+oldname)
				return nil
			})
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if code := sandbox.ExitCode(err); code != sandbox.ExitRuntime {
				t.Fatalf("expected ExitRuntime (1), got %d (%v)", code, err)
			}
			if len(createdLinks) != 0 {
				t.Fatalf("escaping symlink must not reach symlink creation, got %v", createdLinks)
			}
		})
	}
}

func TestExtractArchive_ZipContainmentRejections(t *testing.T) {
	cases := []struct {
		name    string
		entries []archiveEntry
	}{
		{
			name: "zip_slip_dotdot",
			entries: []archiveEntry{
				{Name: "../escape.txt", Body: []byte("owned")},
			},
		},
		{
			name: "zip_absolute_path",
			entries: []archiveEntry{
				{Name: "/tmp/escape.txt", Body: []byte("owned")},
			},
		},
		{
			name: "zip_absolute_symlink",
			entries: []archiveEntry{
				{Name: "mysql-8.4.4/bin/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
			},
		},
		{
			name: "zip_relative_escaping_symlink",
			entries: []archiveEntry{
				{Name: "mysql-8.4.4/bin/link", Typeflag: tar.TypeSymlink, Linkname: "../../escape"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			arcPath := filepath.Join(tmp, "evil.zip")
			writeZipFile(t, arcPath, tc.entries)
			dest := filepath.Join(tmp, "out")
			if err := os.MkdirAll(dest, 0o755); err != nil {
				t.Fatal(err)
			}

			err := extractArchive(context.Background(), arcPath, "zip", dest, func(oldname, newname string) error {
				return nil
			})
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if code := sandbox.ExitCode(err); code != sandbox.ExitRuntime {
				t.Fatalf("expected ExitRuntime (1), got %d (%v)", code, err)
			}
		})
	}
}

func TestExtractArchive_FormatsPreservedTreeAndValidSymlink(t *testing.T) {
	entries := []archiveEntry{
		{Name: "mariadb-11.8.2-linux-x86_64/", Typeflag: tar.TypeDir},
		{Name: "mariadb-11.8.2-linux-x86_64/bin/mariadbd", Body: []byte("server-bin"), Mode: 0o755},
		{Name: "mariadb-11.8.2-linux-x86_64/bin/mariadb", Body: []byte("client-bin"), Mode: 0o755},
		{Name: "mariadb-11.8.2-linux-x86_64/bin/mysql", Typeflag: tar.TypeSymlink, Linkname: "mariadb"},
		{Name: "mariadb-11.8.2-linux-x86_64/bin/mariadbd.pdb", Body: []byte("debug-symbols")},
		{Name: "mariadb-11.8.2-linux-x86_64/bin/mariadbd-debug", Body: []byte("debug-server")},
		{Name: "mariadb-11.8.2-linux-x86_64/lib/libmariadb.so.3", Body: []byte("shared-lib")},
		{Name: "mariadb-11.8.2-linux-x86_64/share/english/errmsg.sys", Body: []byte("errmsg")},
		{Name: "mariadb-11.8.2-linux-x86_64/scripts/mariadb-install-db", Body: []byte("#!/bin/sh\n"), Mode: 0o755},
		{Name: "mariadb-11.8.2-linux-x86_64/mysql-test/t/sample.test", Body: []byte("test")},
		{Name: "mariadb-11.8.2-linux-x86_64/sql-bench/run-all-tests", Body: []byte("bench")},
		{Name: "mariadb-11.8.2-linux-x86_64/man/man1/mariadb.1", Body: []byte("man")},
		{Name: "mariadb-11.8.2-linux-x86_64/docs/README.txt", Body: []byte("docs")},
	}

	for _, format := range []string{"tar.gz", "tar.xz", "zip"} {
		t.Run(format, func(t *testing.T) {
			tmp := t.TempDir()
			arcPath := filepath.Join(tmp, "pkg."+format)
			switch format {
			case "tar.gz":
				writeTarGZFile(t, arcPath, entries)
			case "tar.xz":
				writeTarXZFile(t, arcPath, entries)
			case "zip":
				writeZipFile(t, arcPath, entries)
			}

			dest := filepath.Join(tmp, "extracted")
			if err := os.MkdirAll(dest, 0o755); err != nil {
				t.Fatal(err)
			}

			type recordedLink struct{ target, linkPath string }
			var links []recordedLink
			symlinkFn := func(oldname, newname string) error {
				links = append(links, recordedLink{target: oldname, linkPath: newname})
				// Attempt real OS symlink; on restricted Windows without symlink
				// privilege, record and still verify containment/preservation.
				if err := os.Symlink(oldname, newname); err != nil {
					if runtime.GOOS == "windows" {
						return nil
					}
					return err
				}
				return nil
			}

			if err := extractArchive(context.Background(), arcPath, format, dest, symlinkFn); err != nil {
				t.Fatalf("extractArchive(%s) failed: %v", format, err)
			}

			// Preserved files MUST exist.
			for _, rel := range []string{
				"bin/mariadbd",
				"bin/mariadb",
				"lib/libmariadb.so.3",
				"share/english/errmsg.sys",
				"scripts/mariadb-install-db",
			} {
				p := filepath.Join(dest, filepath.FromSlash(rel))
				if _, err := os.Stat(p); err != nil {
					t.Errorf("expected preserved file %q to exist: %v", rel, err)
				}
			}

			// Valid internal symlink bin/mysql -> mariadb MUST be preserved.
			if len(links) != 1 || links[0].target != "mariadb" || filepath.Base(links[0].linkPath) != "mysql" {
				t.Fatalf("expected valid internal symlink bin/mysql -> mariadb, got %+v", links)
			}
			if runtime.GOOS != "windows" {
				gotTarget, err := os.Readlink(filepath.Join(dest, "bin", "mysql"))
				if err != nil || gotTarget != "mariadb" {
					t.Fatalf("os.Readlink(bin/mysql) = (%q, %v), want (\"mariadb\", nil)", gotTarget, err)
				}
			}

			// Stripped directories and debug files MUST NOT exist.
			for _, rel := range []string{
				"mysql-test",
				"sql-bench",
				"man",
				"docs",
				"bin/mariadbd.pdb",
				"bin/mariadbd-debug",
			} {
				p := filepath.Join(dest, filepath.FromSlash(rel))
				if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("expected stripped path %q to be absent, got err=%v", rel, err)
				}
			}
		})
	}
}

// --- 2. Manifest & Ed25519 Signature Verification Tests ---

func TestEmbeddedManifest_MatrixAndMariaDBSystemOnly(t *testing.T) {
	specs := []sandbox.EngineSpec{
		{Family: "mysql", Version: "8.4"},
		{Family: "mysql", Version: "8.0"},
		{Family: "mariadb", Version: "11.8"},
		{Family: "mariadb", Version: "10.11"},
	}
	platforms := [][2]string{
		{"windows", "amd64"},
		{"linux", "amd64"},
		{"linux", "arm64"},
		{"darwin", "arm64"},
		{"darwin", "amd64"},
	}

	seenDigests := make(map[string]string)

	for _, spec := range specs {
		for _, plat := range platforms {
			entry, err := ResolveManifestEntry(spec, plat[0], plat[1])
			if err != nil {
				t.Fatalf("ResolveManifestEntry(%s, %s/%s) failed: %v", spec, plat[0], plat[1], err)
			}
			if entry.Family != spec.Family {
				t.Errorf("family = %q, want %q", entry.Family, spec.Family)
			}
			if entry.Version == "" {
				t.Errorf("empty version for %s %s/%s", spec, plat[0], plat[1])
			}
			if _, err := sandbox.ValidateEngineSpec(entry.Family + "@" + entry.Version); err != nil {
				t.Errorf("invalid pinned version %s@%s for %s/%s: %v", entry.Family, entry.Version, plat[0], plat[1], err)
			}

			isMariaDBSystemOnly := spec.Family == "mariadb" &&
				(plat[0] == "darwin" || (plat[0] == "linux" && plat[1] == "arm64"))

			if isMariaDBSystemOnly {
				if !entry.SystemOnly {
					t.Errorf("expected SystemOnly=true for %s on %s/%s", spec, plat[0], plat[1])
				}
				if entry.URL != "" {
					t.Errorf("expected empty URL for system-only %s on %s/%s, got %q", spec, plat[0], plat[1], entry.URL)
				}
				if plat[0] == "darwin" && !strings.Contains(entry.Remediation, "brew install mariadb@"+spec.Version) {
					t.Errorf("expected Homebrew remediation for %s on %s/%s, got %q", spec, plat[0], plat[1], entry.Remediation)
				}
				if plat[0] == "linux" && (!strings.Contains(entry.Remediation, "apt") || !strings.Contains(entry.Remediation, "dnf")) {
					t.Errorf("expected apt/dnf remediation for %s on %s/%s, got %q", spec, plat[0], plat[1], entry.Remediation)
				}
			} else {
				if entry.SystemOnly {
					t.Errorf("expected portable archive (SystemOnly=false) for %s on %s/%s", spec, plat[0], plat[1])
				}
				if entry.Placeholder {
					t.Errorf("embedded manifest entry %s on %s/%s must not be marked placeholder", spec, plat[0], plat[1])
				}
				if !isValidPinnedSHA256(entry.SHA256, entry.Placeholder) {
					t.Errorf("embedded manifest entry %s on %s/%s has invalid or unpinned SHA-256 %q", spec, plat[0], plat[1], entry.SHA256)
				}
				if !strings.HasPrefix(entry.URL, "https://") {
					t.Errorf("expected https URL for %s on %s/%s, got %q", spec, plat[0], plat[1], entry.URL)
				}
				switch entry.Format {
				case "zip", "tar.gz", "tar.xz":
					if !strings.HasSuffix(entry.URL, "."+entry.Format) {
						t.Errorf("URL %q does not match format %q for %s on %s/%s", entry.URL, entry.Format, spec, plat[0], plat[1])
					}
				default:
					t.Errorf("unsupported format %q for %s on %s/%s", entry.Format, spec, plat[0], plat[1])
				}
				if entry.SizeBytes <= 0 || entry.SizeBytes > maxDownloadBytes {
					t.Errorf("size_bytes %d out of bounds (0, %d] for %s on %s/%s", entry.SizeBytes, maxDownloadBytes, spec, plat[0], plat[1])
				}
				id := fmt.Sprintf("%s %s/%s", spec, plat[0], plat[1])
				if prev, dup := seenDigests[entry.SHA256]; dup {
					t.Errorf("duplicate SHA-256 %s shared by %s and %s", entry.SHA256, prev, id)
				}
				seenDigests[entry.SHA256] = id
			}
		}
	}
}

func TestManager_RejectsUnpinnedPlaceholderManifest(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	platKey := runtime.GOOS + "/" + runtime.GOARCH
	cases := []struct {
		name        string
		sha256      string
		placeholder bool
	}{
		{
			name:        "placeholder_flag_true",
			sha256:      strings.Repeat("a", 64),
			placeholder: true,
		},
		{
			name:        "all_zero_sha256_without_flag",
			sha256:      strings.Repeat("0", 64),
			placeholder: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			mgr := &Manager{
				Layout:     testLayout(t),
				HTTPClient: srv.Client(),
				GOOS:       runtime.GOOS,
				GOARCH:     runtime.GOARCH,
				Manifest: &Manifest{
					SchemaVersion: 1,
					Engines: map[string]EngineSeries{
						"mysql@8.4": {
							Family:         "mysql",
							Series:         "8.4",
							DefaultVersion: "8.4.13",
							Platforms: map[string]ManifestEntry{
								platKey: {
									Version:     "8.4.13",
									URL:         srv.URL + "/mysql-8.4.13.zip",
									Format:      "zip",
									SHA256:      tc.sha256,
									SizeBytes:   128,
									Placeholder: tc.placeholder,
								},
							},
						},
					},
				},
				detectSystemHook: func(Driver, sandbox.EngineSpec) (string, bool) { return "", false },
			}

			_, err := mgr.Resolve(context.Background(), sandbox.EngineSpec{Family: "mysql", Version: "8.4"}, "")
			if err == nil {
				t.Fatal("expected unpinned placeholder refusal error, got nil")
			}
			if code := sandbox.ExitCode(err); code != sandbox.ExitRuntime {
				t.Fatalf("expected ExitRuntime (1), got %d (%v)", code, err)
			}
			if !strings.Contains(strings.ToLower(err.Error()), "unpinned placeholder") {
				t.Fatalf("expected unpinned placeholder error, got: %v", err)
			}
			if hits.Load() != 0 {
				t.Fatalf("expected 0 HTTP requests for unpinned placeholder entry, got %d", hits.Load())
			}
		})
	}
}

func TestVerifySignature_Ed25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"schema_version":1,"engines":{}}`)
	sig := ed25519.Sign(priv, payload)

	if err := VerifySignature(payload, sig, pub); err != nil {
		t.Fatalf("valid Ed25519 signature rejected: %v", err)
	}

	tampered := append([]byte(nil), payload...)
	tampered[0] = '['
	if err := VerifySignature(tampered, sig, pub); sandbox.ExitCode(err) != sandbox.ExitIntegrity {
		t.Fatalf("tampered payload: expected ExitIntegrity (5), got %d (%v)", sandbox.ExitCode(err), err)
	}

	if err := VerifySignature(payload, sig[:10], pub); sandbox.ExitCode(err) != sandbox.ExitIntegrity {
		t.Fatalf("short sig: expected ExitIntegrity (5), got %d (%v)", sandbox.ExitCode(err), err)
	}
}

func TestApplyMirrorURL(t *testing.T) {
	orig := "https://cdn.mysql.com/Downloads/MySQL-8.4/mysql-8.4.4-winx64.zip"
	got, err := ApplyMirrorURL(orig, "https://artifactory.corp.local/dbbox-mirror/")
	if err != nil {
		t.Fatalf("ApplyMirrorURL failed: %v", err)
	}
	want := "https://artifactory.corp.local/dbbox-mirror/mysql-8.4.4-winx64.zip"
	if got != want {
		t.Fatalf("ApplyMirrorURL = %q, want %q", got, want)
	}

	if _, err := ApplyMirrorURL(orig, "ftp://invalid-scheme"); sandbox.ExitCode(err) != sandbox.ExitUsage {
		t.Fatalf("invalid mirror URL: expected ExitUsage (2), got %d (%v)", sandbox.ExitCode(err), err)
	}
}

// --- 3. Manager Resolution, SHA-256, Offline Zero-HTTP & --engine-dir Mismatch ---

func TestManager_OfflineZeroHTTP(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	manifest := &Manifest{
		SchemaVersion: 1,
		Engines: map[string]EngineSeries{
			"mysql@8.4": {
				Family:         "mysql",
				Series:         "8.4",
				DefaultVersion: "8.4.4",
				Platforms: map[string]ManifestEntry{
					runtime.GOOS + "/" + runtime.GOARCH: {
						Version:   "8.4.4",
						URL:       srv.URL + "/mysql-8.4.4.zip",
						Format:    "zip",
						SHA256:    strings.Repeat("a", 64),
						SizeBytes: 128,
					},
				},
			},
		},
	}

	mgr := &Manager{
		Layout:           testLayout(t),
		HTTPClient:       srv.Client(),
		Offline:          true,
		GOOS:             runtime.GOOS,
		GOARCH:           runtime.GOARCH,
		Manifest:         manifest,
		detectSystemHook: func(Driver, sandbox.EngineSpec) (string, bool) { return "", false },
	}

	_, err := mgr.Resolve(context.Background(), sandbox.EngineSpec{Family: "mysql", Version: "8.4"}, "")
	if err == nil {
		t.Fatal("expected offline error, got nil")
	}
	if code := sandbox.ExitCode(err); code != sandbox.ExitRuntime {
		t.Fatalf("expected ExitRuntime (1), got %d (%v)", code, err)
	}
	if got := sandbox.ReasonOf(err); got != sandbox.ReasonOffline {
		t.Errorf("reason %q, want offline", got)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests in offline mode, got %d", hits.Load())
	}
	if !strings.Contains(err.Error(), "--engine-dir") || !strings.Contains(err.Error(), "engine install") {
		t.Fatalf("expected offline remediation mentioning --engine-dir and engine install, got: %v", err)
	}
}

func TestManager_DownloadSHA256PassAndMismatchAndCacheLifecycle(t *testing.T) {
	mockBin := buildMockVersionBinary(t)
	mockBinBytes, err := os.ReadFile(mockBin)
	if err != nil {
		t.Fatal(err)
	}

	serverRel := "mysql-8.4.4/bin/mysqld"
	verSidecarRel := "mysql-8.4.4/bin/mysqld.ver"
	clientRel := "mysql-8.4.4/bin/mysql"
	if runtime.GOOS == "windows" {
		serverRel = "mysql-8.4.4/bin/mysqld.exe"
		verSidecarRel = "mysql-8.4.4/bin/mysqld.exe.ver"
		clientRel = "mysql-8.4.4/bin/mysql.exe"
	}

	tmp := t.TempDir()
	zipPath := filepath.Join(tmp, "mysql-8.4.4.zip")
	zipBytes := writeZipFile(t, zipPath, []archiveEntry{
		{Name: serverRel, Body: mockBinBytes, Mode: 0o755},
		{Name: verSidecarRel, Body: []byte("mysqld  Ver 8.4.4 for Test on amd64 (MySQL Community Server - GPL)\n"), Mode: 0o644},
		{Name: clientRel, Body: []byte("client"), Mode: 0o755},
		{Name: "mysql-8.4.4/share/english/errmsg.sys", Body: []byte("msg")},
		{Name: "mysql-8.4.4/mysql-test/skip.test", Body: []byte("skip")},
	})
	goodSHA := sha256Hex(zipBytes)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(zipBytes)
	}))
	defer srv.Close()

	platKey := runtime.GOOS + "/" + runtime.GOARCH

	// Subtest A: SHA-256 mismatch fails closed with ExitIntegrity (5).
	t.Run("sha256_mismatch", func(t *testing.T) {
		badSHA := strings.Repeat("f", 64)
		mgr := &Manager{
			Layout:     testLayout(t),
			HTTPClient: srv.Client(),
			GOOS:       runtime.GOOS,
			GOARCH:     runtime.GOARCH,
			Manifest: &Manifest{
				SchemaVersion: 1,
				Engines: map[string]EngineSeries{
					"mysql@8.4": {
						Family:         "mysql",
						Series:         "8.4",
						DefaultVersion: "8.4.4",
						Platforms: map[string]ManifestEntry{
							platKey: {
								Version:   "8.4.4",
								URL:       srv.URL + "/mysql-8.4.4.zip",
								Format:    "zip",
								SHA256:    badSHA,
								SizeBytes: int64(len(zipBytes)),
							},
						},
					},
				},
			},
			detectSystemHook: func(Driver, sandbox.EngineSpec) (string, bool) { return "", false },
		}

		_, err := mgr.Resolve(context.Background(), sandbox.EngineSpec{Family: "mysql", Version: "8.4"}, "")
		if err == nil {
			t.Fatal("expected SHA-256 mismatch error, got nil")
		}
		if sandbox.ExitCode(err) != sandbox.ExitIntegrity {
			t.Fatalf("expected ExitIntegrity (5), got %d (%v)", sandbox.ExitCode(err), err)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "sha-256 mismatch") {
			t.Fatalf("expected SHA-256 mismatch message, got: %v", err)
		}
	})

	// Subtest B: Valid SHA-256 passes, populates .verified cache, subsequent resolve hits cache with 0 HTTP,
	// VerifyCached passes, and RemoveCached prunes engine + matching templates.
	t.Run("sha256_pass_cache_verify_remove", func(t *testing.T) {
		hits.Store(0)
		layout := testLayout(t)
		mgr := &Manager{
			Layout:     layout,
			HTTPClient: srv.Client(),
			MirrorURL:  srv.URL + "/mirror",
			GOOS:       runtime.GOOS,
			GOARCH:     runtime.GOARCH,
			Manifest: &Manifest{
				SchemaVersion: 1,
				Engines: map[string]EngineSeries{
					"mysql@8.4": {
						Family:         "mysql",
						Series:         "8.4",
						DefaultVersion: "8.4.4",
						Platforms: map[string]ManifestEntry{
							platKey: {
								Version:   "8.4.4",
								URL:       "https://cdn.example.invalid/Downloads/mysql-8.4.4.zip",
								Format:    "zip",
								SHA256:    goodSHA,
								SizeBytes: int64(len(zipBytes)),
							},
						},
					},
				},
			},
			detectSystemHook: func(Driver, sandbox.EngineSpec) (string, bool) { return "", false },
		}

		spec := sandbox.EngineSpec{Family: "mysql", Version: "8.4"}
		res, err := mgr.Resolve(context.Background(), spec, "")
		if err != nil {
			t.Fatalf("Resolve download failed: %v", err)
		}
		if res.Source != "downloaded" {
			t.Fatalf("Source = %q, want downloaded", res.Source)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 1 HTTP hit, got %d", hits.Load())
		}
		if !isRegularFile(filepath.Join(res.BaseDir, ".verified")) {
			t.Fatalf("expected .verified sentinel in %q", res.BaseDir)
		}
		if _, err := os.Stat(filepath.Join(res.BaseDir, "mysql-test")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected mysql-test/ to be stripped")
		}

		// Second resolve MUST hit verified local cache with zero HTTP traffic.
		res2, err := mgr.Resolve(context.Background(), spec, "")
		if err != nil {
			t.Fatalf("cached Resolve failed: %v", err)
		}
		if res2.Source != "cache" || res2.BaseDir != res.BaseDir {
			t.Fatalf("expected cache hit for %q, got %+v", res.BaseDir, res2)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 0 additional HTTP hits on cache hit, got total %d", hits.Load())
		}

		// ListInstalled & VerifyCached.
		installed, err := mgr.ListInstalled()
		if err != nil || len(installed) != 1 || !installed[0].Verified {
			t.Fatalf("ListInstalled = (%+v, %v), want 1 verified engine", installed, err)
		}
		if _, err := mgr.VerifyCached(context.Background()); err != nil {
			t.Fatalf("VerifyCached failed: %v", err)
		}

		// Seed a matching golden template dir and verify RemoveCached(..., true) prunes both.
		tplDir := filepath.Join(layout.TemplatesDir(), TemplateCacheKey("mysql", "8.4.4", 1))
		if err := os.MkdirAll(filepath.Join(tplDir, "data"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.RemoveCached(context.Background(), spec, true); err != nil {
			t.Fatalf("RemoveCached failed: %v", err)
		}
		if _, err := os.Stat(res.BaseDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected cached engine dir removed, err=%v", err)
		}
		if _, err := os.Stat(tplDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected matching template dir pruned, err=%v", err)
		}
	})
}

func TestManager_EngineDirOverrideFamilyMismatchAndMatch(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	mgr := &Manager{
		Layout:     testLayout(t),
		HTTPClient: srv.Client(),
	}

	// Create a mock MariaDB engine directory.
	mariaDir := filepath.Join(t.TempDir(), "mariadb-custom")
	mariaExe := filepath.Join(mariaDir, "bin", "mariadbd")
	if runtime.GOOS == "windows" {
		mariaExe += ".exe"
	}
	installMockBinary(t, mariaExe, "mariadbd  Ver 11.8.2-MariaDB for Linux on x86_64 (MariaDB Server)")

	// Requesting mysql@8.4 with a MariaDB --engine-dir MUST fail with ExitUsage (2) and 0 HTTP.
	_, err := mgr.Resolve(context.Background(), sandbox.EngineSpec{Family: "mysql", Version: "8.4"}, mariaDir)
	if err == nil {
		t.Fatal("expected family mismatch error, got nil")
	}
	if code := sandbox.ExitCode(err); code != sandbox.ExitUsage {
		t.Fatalf("expected ExitUsage (2) on family mismatch, got %d (%v)", code, err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests with --engine-dir, got %d", hits.Load())
	}

	// Requesting mariadb@11.8 with the same --engine-dir succeeds with 0 HTTP.
	res, err := mgr.Resolve(context.Background(), sandbox.EngineSpec{Family: "mariadb", Version: "11.8"}, mariaDir)
	if err != nil {
		t.Fatalf("expected matching --engine-dir to succeed, got: %v", err)
	}
	if res.Source != "override" || res.Spec.Family != "mariadb" || res.Spec.Version != "11.8.2" {
		t.Fatalf("unexpected ResolvedEngine: %+v", res)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests, got %d", hits.Load())
	}

	// A relative folder is stored in instance.json, so it must become absolute.
	t.Chdir(filepath.Dir(mariaDir))
	res, err = mgr.Resolve(context.Background(), sandbox.EngineSpec{Family: "mariadb", Version: "11.8"}, "mariadb-custom")
	if err != nil {
		t.Fatalf("relative --engine-dir: %v", err)
	}
	if !filepath.IsAbs(res.BaseDir) || !filepath.IsAbs(res.ServerBin) {
		t.Fatalf("relative --engine-dir gave BaseDir=%q ServerBin=%q, want absolute paths", res.BaseDir, res.ServerBin)
	}
}

// --- 4. MySQL vs MariaDB BuildStartArgs & InitGoldenTemplate Matrices ---

func createFakeEngineDir(t *testing.T, family, goos string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), family+"-"+goos)
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	switch family {
	case "mysql":
		name := "mysqld"
		if goos == "windows" {
			name = "mysqld.exe"
		}
		if err := os.WriteFile(filepath.Join(dir, "bin", name), []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	case "mariadb":
		if goos == "windows" {
			for _, f := range []string{"mariadbd.exe", "mariadb-install-db.exe"} {
				if err := os.WriteFile(filepath.Join(dir, "bin", f), []byte("stub"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
		} else {
			if err := os.WriteFile(filepath.Join(dir, "bin", "mariadbd"), []byte("stub"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "scripts", "mariadb-install-db"), []byte("stub"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

func containsArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func containsArgPrefix(args []string, prefix string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, prefix) {
			return true
		}
	}
	return false
}

func TestBuildStartArgs_MySQLMatrix(t *testing.T) {
	cases := []struct {
		name           string
		goos           string
		uid            *int
		hostEUID       int
		version        string
		lctn           int
		socket         string
		sqlMode        string
		initSQL        string
		wantNoMonitor  bool
		wantUserRoot   bool
		wantSocket     bool
		wantLegacyRedo bool
	}{
		{
			name:          "windows_8.4_uid0_no_user_root_yes_no_monitor",
			goos:          "windows",
			uid:           intPtr(0),
			hostEUID:      0,
			version:       "8.4.4",
			lctn:          1,
			socket:        "/ignored/on/windows.sock",
			sqlMode:       "STRICT_TRANS_TABLES",
			initSQL:       `C:\inst\bootstrap.sql`,
			wantNoMonitor: true,
			wantUserRoot:  false,
			wantSocket:    false,
		},
		{
			name:          "linux_8.4_nonroot",
			goos:          "linux",
			uid:           intPtr(1000),
			hostEUID:      1000,
			version:       "8.4.4",
			lctn:          0,
			socket:        "/tmp/dbbox-1000/s/abcd1234.sock",
			wantNoMonitor: false,
			wantUserRoot:  false,
			wantSocket:    true,
		},
		{
			name:          "linux_8.4_nil_uid_defaults_nonroot_no_user_root",
			goos:          "linux",
			uid:           nil,
			hostEUID:      1000,
			version:       "8.4.4",
			lctn:          0,
			socket:        "/tmp/dbbox-1000/s/abcd1234.sock",
			wantNoMonitor: false,
			wantUserRoot:  false,
			wantSocket:    true,
		},
		{
			name:          "linux_8.4_nil_uid_defaults_root_adds_user_root",
			goos:          "linux",
			uid:           nil,
			hostEUID:      0,
			version:       "8.4.4",
			lctn:          0,
			socket:        "/tmp/dbbox-0/s/abcd1234.sock",
			wantNoMonitor: false,
			wantUserRoot:  true,
			wantSocket:    true,
		},
		{
			name:          "linux_8.4_root_uid0",
			goos:          "linux",
			uid:           intPtr(0),
			hostEUID:      1000,
			version:       "8.4.4",
			lctn:          0,
			socket:        "/tmp/dbbox-0/s/abcd1234.sock",
			wantNoMonitor: false,
			wantUserRoot:  true,
			wantSocket:    true,
		},
		{
			name:           "darwin_8.0.28_legacy_redo",
			goos:           "darwin",
			uid:            intPtr(501),
			hostEUID:       501,
			version:        "8.0.28",
			lctn:           2,
			socket:         "/tmp/dbbox-501/s/abcd1234.sock",
			wantNoMonitor:  false,
			wantUserRoot:   false,
			wantSocket:     true,
			wantLegacyRedo: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			basedir := createFakeEngineDir(t, "mysql", tc.goos)
			hostUID := tc.hostEUID
			drv := &mysqlDriver{goos: tc.goos, euidFunc: func() int { return hostUID }}
			cfg := StartConfig{
				BaseDir: basedir,
				Inst: sandbox.Instance{
					Engine:   "mysql",
					Version:  tc.version,
					Database: "app",
					LCTN:     tc.lctn,
					RAM:      "128M",
					Timezone: "+00:00",
					SQLMode:  tc.sqlMode,
				},
				DataDir:      "/inst/data",
				TmpDir:       "/inst/tmp",
				ErrorLogPath: "/inst/logs/error.log",
				Port:         23102,
				SocketPath:   tc.socket,
				InitSQLPath:  tc.initSQL,
				UID:          tc.uid,
			}

			bin, args, err := drv.BuildStartArgs(cfg)
			if err != nil {
				t.Fatalf("BuildStartArgs failed: %v", err)
			}
			if bin == "" {
				t.Fatal("expected non-empty binary path")
			}
			if len(args) == 0 || args[0] != "--no-defaults" {
				t.Fatalf("args[0] = %v, want --no-defaults strictly as argv[1]", args)
			}

			required := []string{
				"--bind-address=127.0.0.1",
				"--port=23102",
				"--datadir=/inst/data",
				"--tmpdir=/inst/tmp",
				"--log-error=/inst/logs/error.log",
				"--skip-name-resolve",
				"--mysqlx=OFF",
				"--skip-log-bin",
				"--performance-schema=OFF",
				"--innodb-buffer-pool-size=128M",
				"--max-allowed-packet=512M",
				"--local-infile=0",
				"--secure-file-priv=NULL",
				fmt.Sprintf("--lower-case-table-names=%d", tc.lctn),
				"--default-time-zone=+00:00",
				"--log-error-verbosity=2",
			}
			for _, flag := range required {
				if !containsArg(args, flag) {
					t.Errorf("missing required MySQL flag %q in %v", flag, args)
				}
			}

			// Forbidden flags MUST never appear.
			for _, bad := range []string{"--skip-named-pipe", "--skip-log-error-verbosity", "--log-warnings=2"} {
				if containsArg(args, bad) {
					t.Errorf("forbidden flag %q found in MySQL args: %v", bad, args)
				}
			}

			if containsArg(args, "--no-monitor") != tc.wantNoMonitor {
				t.Errorf("--no-monitor present=%v, want %v (goos=%s)", containsArg(args, "--no-monitor"), tc.wantNoMonitor, tc.goos)
			}
			if containsArg(args, "--user=root") != tc.wantUserRoot {
				t.Errorf("--user=root present=%v, want %v (goos=%s, uid=%v, hostEUID=%d)", containsArg(args, "--user=root"), tc.wantUserRoot, tc.goos, tc.uid, tc.hostEUID)
			}
			if containsArgPrefix(args, "--socket=") != tc.wantSocket {
				t.Errorf("--socket present=%v, want %v", containsArgPrefix(args, "--socket="), tc.wantSocket)
			}
			if tc.wantLegacyRedo {
				if !containsArg(args, "--innodb-log-file-size=32M") {
					t.Errorf("expected --innodb-log-file-size=32M for %s", tc.version)
				}
			} else {
				if !containsArg(args, "--innodb-redo-log-capacity=64M") {
					t.Errorf("expected --innodb-redo-log-capacity=64M for %s", tc.version)
				}
			}
			if tc.sqlMode != "" && !containsArg(args, "--sql-mode="+tc.sqlMode) {
				t.Errorf("expected --sql-mode=%s", tc.sqlMode)
			}
			if tc.initSQL != "" && !containsArg(args, "--init-file="+tc.initSQL) {
				t.Errorf("expected --init-file=%s", tc.initSQL)
			}
		})
	}
}

func TestBuildStartArgs_MariaDBMatrix(t *testing.T) {
	cases := []struct {
		name         string
		goos         string
		uid          *int
		hostEUID     int
		lctn         int
		socket       string
		wantUserRoot bool
		wantSocket   bool
	}{
		{
			name:         "windows_11.8",
			goos:         "windows",
			uid:          intPtr(0),
			hostEUID:     0,
			lctn:         1,
			socket:       "/ignored.sock",
			wantUserRoot: false,
			wantSocket:   false,
		},
		{
			name:         "linux_11.8_root",
			goos:         "linux",
			uid:          intPtr(0),
			hostEUID:     1000,
			lctn:         0,
			socket:       "/tmp/dbbox-0/s/abcd1234.sock",
			wantUserRoot: true,
			wantSocket:   true,
		},
		{
			name:         "linux_11.8_nil_uid_nonroot",
			goos:         "linux",
			uid:          nil,
			hostEUID:     1000,
			lctn:         0,
			socket:       "/tmp/dbbox-1000/s/abcd1234.sock",
			wantUserRoot: false,
			wantSocket:   true,
		},
		{
			name:         "darwin_10.11_nonroot",
			goos:         "darwin",
			uid:          intPtr(501),
			hostEUID:     501,
			lctn:         2,
			socket:       "/tmp/dbbox-501/s/abcd1234.sock",
			wantUserRoot: false,
			wantSocket:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			basedir := createFakeEngineDir(t, "mariadb", tc.goos)
			hostUID := tc.hostEUID
			drv := &mariadbDriver{goos: tc.goos, euidFunc: func() int { return hostUID }}
			cfg := StartConfig{
				BaseDir: basedir,
				Inst: sandbox.Instance{
					Engine:   "mariadb",
					Version:  "11.8.2",
					Database: "app",
					LCTN:     tc.lctn,
					RAM:      "64M",
					Timezone: "+02:00",
				},
				DataDir:      "/inst/data",
				TmpDir:       "/inst/tmp",
				EmptyDir:     "/inst/empty",
				ErrorLogPath: "/inst/logs/error.log",
				Port:         23105,
				SocketPath:   tc.socket,
				UID:          tc.uid,
			}

			_, args, err := drv.BuildStartArgs(cfg)
			if err != nil {
				t.Fatalf("BuildStartArgs failed: %v", err)
			}
			if args[0] != "--no-defaults" {
				t.Fatalf("args[0] = %q, want --no-defaults", args[0])
			}

			required := []string{
				"--bind-address=127.0.0.1",
				"--port=23105",
				"--datadir=/inst/data",
				"--tmpdir=/inst/tmp",
				"--log-error=/inst/logs/error.log",
				"--skip-name-resolve",
				"--skip-log-bin",
				"--performance-schema=OFF",
				"--innodb-buffer-pool-size=64M",
				"--max-allowed-packet=512M",
				"--local-infile=0",
				"--secure-file-priv=/inst/empty",
				fmt.Sprintf("--lower-case-table-names=%d", tc.lctn),
				"--default-time-zone=+02:00",
				"--log-warnings=2",
				"--skip-symbolic-links",
			}
			for _, flag := range required {
				if !containsArg(args, flag) {
					t.Errorf("missing required MariaDB flag %q in %v", flag, args)
				}
			}

			// MariaDB MUST NEVER pass --secure-file-priv=NULL, --no-monitor,
			// --mysqlx=OFF, --skip-named-pipe, or --skip-log-error-verbosity.
			for _, bad := range []string{
				"--secure-file-priv=NULL",
				"--no-monitor",
				"--mysqlx=OFF",
				"--skip-named-pipe",
				"--skip-log-error-verbosity",
				"--log-error-verbosity=2",
			} {
				if containsArg(args, bad) {
					t.Errorf("forbidden MariaDB flag %q found in %v", bad, args)
				}
			}
			if containsArg(args, "--user=root") != tc.wantUserRoot {
				t.Errorf("--user=root = %v, want %v", containsArg(args, "--user=root"), tc.wantUserRoot)
			}
			if containsArgPrefix(args, "--socket=") != tc.wantSocket {
				t.Errorf("--socket = %v, want %v", containsArgPrefix(args, "--socket="), tc.wantSocket)
			}
		})
	}

	// EmptyDir missing on MariaDB MUST fail with ExitUsage (2).
	basedir := createFakeEngineDir(t, "mariadb", "linux")
	drv := &mariadbDriver{goos: "linux"}
	_, _, err := drv.BuildStartArgs(StartConfig{
		BaseDir:      basedir,
		Inst:         sandbox.Instance{Engine: "mariadb", LCTN: 0},
		DataDir:      "/d",
		TmpDir:       "/t",
		ErrorLogPath: "/e.log",
		Port:         23105,
	})
	if sandbox.ExitCode(err) != sandbox.ExitUsage {
		t.Fatalf("expected ExitUsage (2) when MariaDB EmptyDir is empty, got %d (%v)", sandbox.ExitCode(err), err)
	}
}

func TestMariaDB_BuildInitTemplateCmd_WindowsVsUnix(t *testing.T) {
	// Windows: mariadb-install-db.exe --datadir=<tplDataDir> (NO --no-defaults!)
	winDir := createFakeEngineDir(t, "mariadb", "windows")
	winDrv := &mariadbDriver{goos: "windows"}
	winBin, winArgs, err := winDrv.buildInitTemplateCmd(winDir, `C:\tpl\data`, TemplateConfig{LCTN: 1, Version: "11.8.2"})
	if err != nil {
		t.Fatalf("Windows buildInitTemplateCmd failed: %v", err)
	}
	if !strings.HasSuffix(strings.ToLower(winBin), "mariadb-install-db.exe") {
		t.Fatalf("unexpected Windows init binary %q", winBin)
	}
	if containsArg(winArgs, "--no-defaults") {
		t.Fatalf("Windows mariadb-install-db.exe must NOT receive --no-defaults: %v", winArgs)
	}
	if !containsArg(winArgs, `--datadir=C:\tpl\data`) {
		t.Fatalf("expected --datadir on Windows, got %v", winArgs)
	}

	// Linux root: scripts/mariadb-install-db preferred, --no-defaults strictly argv[1], --user=root.
	linDir := createFakeEngineDir(t, "mariadb", "linux")
	linDrv := &mariadbDriver{goos: "linux", euidFunc: func() int { return 0 }}
	linBin, linArgs, err := linDrv.buildInitTemplateCmd(linDir, "/tpl/data", TemplateConfig{LCTN: 0, Version: "11.8.2"})
	if err != nil {
		t.Fatalf("Linux buildInitTemplateCmd failed: %v", err)
	}
	if !strings.HasSuffix(filepath.ToSlash(linBin), "scripts/mariadb-install-db") {
		t.Fatalf("expected scripts/mariadb-install-db first, got %q", linBin)
	}
	if len(linArgs) == 0 || linArgs[0] != "--no-defaults" {
		t.Fatalf("expected --no-defaults at args[0], got %v", linArgs)
	}
	for _, want := range []string{
		"--basedir=" + linDir,
		"--datadir=/tpl/data",
		"--auth-root-authentication-method=normal",
		"--skip-test-db",
		"--user=root",
	} {
		if !containsArg(linArgs, want) {
			t.Errorf("missing Unix mariadb-install-db arg %q in %v", want, linArgs)
		}
	}
}

// --- 5. Bootstrap SQL vs Per-Boot Init SQL Tests ---

func TestSQLGeneration_MySQLAndMariaDB(t *testing.T) {
	origHostFn := currentHostnameFn
	origUserFn := currentOSUsernameFn
	currentHostnameFn = func() (string, error) { return "devbox.local", nil }
	currentOSUsernameFn = func() string { return "alice" }
	t.Cleanup(func() {
		currentHostnameFn = origHostFn
		currentOSUsernameFn = origUserFn
	})

	inst := sandbox.Instance{
		Engine:   "mysql",
		Version:  "8.4.4",
		Database: "shop_dev",
		OwnerID:  "0123456789abcdef0123456789abcdef",
	}
	creds := testCreds()

	cases := []struct {
		family    string
		adminPriv string
		rwPriv    string
		forbid    string
	}{
		{
			family:    "mysql",
			adminPriv: "GRANT ALL PRIVILEGES ON *.* TO 'dbbox_admin'@'localhost' WITH GRANT OPTION;",
			rwPriv:    "PROCESS, REPLICATION CLIENT",
			forbid:    "SUPER",
		},
		{
			family:    "mariadb",
			adminPriv: "GRANT ALL PRIVILEGES ON *.* TO 'dbbox_admin'@'localhost' WITH GRANT OPTION;",
			rwPriv:    "PROCESS, SLAVE MONITOR",
			forbid:    "SYSTEM_VARIABLES_ADMIN",
		},
	}

	for _, tc := range cases {
		t.Run(tc.family, func(t *testing.T) {
			drv, err := DriverFor(tc.family)
			if err != nil {
				t.Fatal(err)
			}

			bootSQL, err := drv.GenerateBootstrapSQL(inst, creds)
			if err != nil {
				t.Fatalf("GenerateBootstrapSQL failed: %v", err)
			}

			// Bootstrap MUST create <db>, _dbbox.meta, dual hosts, escaped \_, and harden root/test/os-user.
			mustContain := []string{
				"CREATE DATABASE IF NOT EXISTS `shop_dev` CHARACTER SET utf8mb4;",
				"CREATE DATABASE IF NOT EXISTS `_dbbox`",
				"CREATE TABLE IF NOT EXISTS `_dbbox`.`meta`",
				"INSERT INTO `_dbbox`.`meta` (`id`, `owner_id`) VALUES (1, '0123456789abcdef0123456789abcdef')",
				"'dbbox_admin'@'127.0.0.1'",
				"'dbbox_admin'@'localhost'",
				"'dbbox_rw'@'127.0.0.1'",
				"'dbbox_rw'@'localhost'",
				"'dbbox_ro'@'127.0.0.1'",
				"'dbbox_ro'@'localhost'",
				tc.adminPriv,
				"GRANT ALL PRIVILEGES ON `\\_dbbox`.* TO 'dbbox_admin'@'127.0.0.1'",
				"GRANT ALL PRIVILEGES ON `\\_dbbox`.* TO 'dbbox_admin'@'localhost'",
				"GRANT ALL PRIVILEGES ON `shop\\_dev`.* TO 'dbbox_rw'@'127.0.0.1'",
				"GRANT ALL PRIVILEGES ON `shop\\_dev`.* TO 'dbbox_rw'@'localhost'",
				tc.rwPriv,
				"GRANT SELECT, SHOW VIEW ON `shop\\_dev`.* TO 'dbbox_ro'@'127.0.0.1'",
				"GRANT SELECT, SHOW VIEW ON `shop\\_dev`.* TO 'dbbox_ro'@'localhost'",
				"DROP USER IF EXISTS ''@'localhost'",
				"DROP USER IF EXISTS 'root'@'127.0.0.1'",
				"DROP USER IF EXISTS 'root'@'::1'",
				"DROP USER IF EXISTS 'root'@'devbox.local'",
				"DROP USER IF EXISTS ''@'devbox.local'",
				"DROP USER IF EXISTS 'alice'@'localhost'",
				"DROP DATABASE IF EXISTS `test`",
				"ALTER USER IF EXISTS 'root'@'localhost' ACCOUNT LOCK",
			}
			for _, s := range mustContain {
				if !strings.Contains(bootSQL, s) {
					t.Errorf("%s bootstrap SQL missing %q\nSQL:\n%s", tc.family, s, bootSQL)
				}
			}
			if strings.Contains(bootSQL, tc.forbid) {
				t.Errorf("%s bootstrap SQL must not contain %q", tc.family, tc.forbid)
			}
			if strings.Contains(bootSQL, "GRANT FILE") || strings.Contains(bootSQL, ", FILE") {
				t.Errorf("%s bootstrap SQL must never grant FILE privilege", tc.family)
			}

			// Per-boot init SQL MUST NEVER contain CREATE DATABASE (or CREATE SCHEMA),
			// while still upserting owner_id and ensuring role grants.
			perBootSQL, err := drv.GeneratePerBootInitSQL(inst, creds)
			if err != nil {
				t.Fatalf("GeneratePerBootInitSQL failed: %v", err)
			}
			upperPerBoot := strings.ToUpper(perBootSQL)
			if strings.Contains(upperPerBoot, "CREATE DATABASE") || strings.Contains(upperPerBoot, "CREATE SCHEMA") {
				t.Fatalf("%s per-boot SQL must NEVER contain CREATE DATABASE/SCHEMA:\n%s", tc.family, perBootSQL)
			}
			for _, s := range []string{
				"INSERT INTO `_dbbox`.`meta` (`id`, `owner_id`) VALUES (1, '0123456789abcdef0123456789abcdef')",
				"'dbbox_admin'@'127.0.0.1'",
				"'dbbox_admin'@'localhost'",
				"GRANT ALL PRIVILEGES ON `shop\\_dev`.* TO 'dbbox_rw'@'127.0.0.1'",
				"GRANT SELECT, SHOW VIEW ON `shop\\_dev`.* TO 'dbbox_ro'@'localhost'",
				tc.adminPriv,
				tc.rwPriv,
			} {
				if !strings.Contains(perBootSQL, s) {
					t.Errorf("%s per-boot SQL missing %q", tc.family, s)
				}
			}
		})
	}
}

// --- 6. DSN Formatting & Redaction Tests ---

func TestDSNFormatting_RedactionAndTLS(t *testing.T) {
	inst := sandbox.Instance{Engine: "mysql", Database: "shop"}
	creds := testCreds()

	mysqlDrv, _ := DriverFor("mysql")
	mariaDrv, _ := DriverFor("mariadb")

	if got := mysqlDrv.AdminDSN("127.0.0.1", 23102, "", creds); got != "dbbox_admin:"+creds.AdminPassword+"@tcp(127.0.0.1:23102)/?tls=skip-verify&parseTime=true" {
		t.Fatalf("MySQL TCP AdminDSN = %q", got)
	}
	if got := mysqlDrv.AdminDSN("127.0.0.1", 23102, "/tmp/db.sock", creds); got != "dbbox_admin:"+creds.AdminPassword+"@unix(/tmp/db.sock)/?parseTime=true" {
		t.Fatalf("MySQL Unix AdminDSN = %q", got)
	}
	if got := mariaDrv.AdminDSN("127.0.0.1", 23102, "", creds); got != "dbbox_admin:"+creds.AdminPassword+"@tcp(127.0.0.1:23102)/?parseTime=true" {
		t.Fatalf("MariaDB TCP AdminDSN = %q", got)
	}

	formats := []string{"uri", "go", "jdbc", "env", "shell", "json"}
	for _, f := range formats {
		redacted, err := mysqlDrv.FormatDSN(inst, "127.0.0.1", 23102, creds, sandbox.RoleRW, f, false)
		if err != nil {
			t.Fatalf("MySQL FormatDSN(%s, false) failed: %v", f, err)
		}
		if strings.Contains(redacted, creds.RWPassword) {
			t.Errorf("FormatDSN(%s, withPassword=false) leaked password: %q", f, redacted)
		}

		withPass, err := mysqlDrv.FormatDSN(inst, "127.0.0.1", 23102, creds, sandbox.RoleRW, f, true)
		if err != nil {
			t.Fatalf("MySQL FormatDSN(%s, true) failed: %v", f, err)
		}
		if !strings.Contains(withPass, creds.RWPassword) {
			t.Errorf("FormatDSN(%s, withPassword=true) missing password: %q", f, withPass)
		}
	}

	// Verify MySQL TLS params specifically.
	uri, _ := mysqlDrv.FormatDSN(inst, "127.0.0.1", 23102, creds, sandbox.RoleRW, "uri", false)
	if uri != "mysql://dbbox_rw@127.0.0.1:23102/shop" {
		t.Errorf("MySQL URI = %q", uri)
	}
	goDSN, _ := mysqlDrv.FormatDSN(inst, "127.0.0.1", 23102, creds, sandbox.RoleRO, "go", false)
	if !strings.Contains(goDSN, "tls=skip-verify") || !strings.Contains(goDSN, "dbbox_ro@tcp(127.0.0.1:23102)/shop?") {
		t.Errorf("MySQL Go DSN = %q", goDSN)
	}
	jdbc, _ := mysqlDrv.FormatDSN(inst, "127.0.0.1", 23102, creds, sandbox.RoleRW, "jdbc", false)
	if !strings.Contains(jdbc, "useSSL=true") || !strings.Contains(jdbc, "allowPublicKeyRetrieval=true") {
		t.Errorf("MySQL JDBC DSN = %q", jdbc)
	}
	// RoleAdmin must not bind to application database.
	adminURI, _ := mysqlDrv.FormatDSN(inst, "127.0.0.1", 23102, creds, sandbox.RoleAdmin, "uri", false)
	if adminURI != "mysql://dbbox_admin@127.0.0.1:23102/" {
		t.Errorf("MySQL Admin URI = %q", adminURI)
	}
	// JSON redaction check.
	jsonStr, _ := mariaDrv.FormatDSN(inst, "127.0.0.1", 23102, creds, sandbox.RoleRW, "json", false)
	var parsed map[string]any
	if err := json.Unmarshal([]byte(jsonStr), &parsed); err != nil {
		t.Fatalf("FormatDSN json unmarshal failed: %v", err)
	}
	if _, hasPwd := parsed["password"]; hasPwd {
		t.Errorf("redacted JSON DSN must omit password field: %s", jsonStr)
	}
}

// --- 7. VerifyOwnership & QuiesceAndShutdown Mock DB Tests ---

type mockSQLConnector struct {
	dataDir   string
	ownerID   string
	ownerErr  error
	execErr   error
	execErrFn func(query string) error
	mu        sync.Mutex
	executed  []string
}

func (c *mockSQLConnector) Connect(context.Context) (driver.Conn, error) {
	return &mockSQLConn{c: c}, nil
}
func (c *mockSQLConnector) Driver() driver.Driver { return nil }

type mockSQLConn struct{ c *mockSQLConnector }

func (m *mockSQLConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not implemented") }
func (m *mockSQLConn) Close() error                        { return nil }
func (m *mockSQLConn) Begin() (driver.Tx, error)           { return nil, errors.New("not implemented") }

func (m *mockSQLConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	m.c.mu.Lock()
	m.c.executed = append(m.c.executed, query)
	fn := m.c.execErrFn
	fixedErr := m.c.execErr
	m.c.mu.Unlock()
	if fn != nil {
		if err := fn(query); err != nil {
			return nil, err
		}
		return driver.RowsAffected(0), nil
	}
	if fixedErr != nil {
		return nil, fixedErr
	}
	return driver.RowsAffected(0), nil
}

func (m *mockSQLConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	switch {
	case strings.Contains(query, "@@datadir"):
		return &singleStringRow{col: "@@datadir", val: m.c.dataDir}, nil
	case strings.Contains(query, "_dbbox.meta"):
		if m.c.ownerErr != nil {
			return nil, m.c.ownerErr
		}
		return &singleStringRow{col: "owner_id", val: m.c.ownerID}, nil
	default:
		return nil, fmt.Errorf("unexpected query %q", query)
	}
}

type singleStringRow struct {
	col  string
	val  string
	done bool
}

func (r *singleStringRow) Columns() []string { return []string{r.col} }
func (r *singleStringRow) Close() error      { return nil }
func (r *singleStringRow) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	return nil
}

func TestVerifyOwnershipAndQuiesceAndShutdown(t *testing.T) {
	drv, _ := DriverFor("mysql")
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Exact match (even with MySQL trailing slash).
	conn := &mockSQLConnector{
		dataDir: dataDir + string(filepath.Separator),
		ownerID: "deadbeef0123456789abcdef01234567",
	}
	db := sql.OpenDB(conn)
	defer db.Close()

	if err := drv.VerifyOwnership(context.Background(), db, dataDir, "deadbeef0123456789abcdef01234567"); err != nil {
		t.Fatalf("VerifyOwnership exact match failed: %v", err)
	}

	// Mismatched datadir -> ExitRefusal (3).
	if err := drv.VerifyOwnership(context.Background(), db, filepath.Join(t.TempDir(), "other"), "deadbeef0123456789abcdef01234567"); sandbox.ExitCode(err) != sandbox.ExitRefusal {
		t.Fatalf("datadir mismatch: expected ExitRefusal (3), got %d (%v)", sandbox.ExitCode(err), err)
	}

	// Mismatched owner_id -> ExitRefusal (3).
	if err := drv.VerifyOwnership(context.Background(), db, dataDir, "00000000000000000000000000000000"); sandbox.ExitCode(err) != sandbox.ExitRefusal {
		t.Fatalf("owner_id mismatch: expected ExitRefusal (3), got %d (%v)", sandbox.ExitCode(err), err)
	}

	// Missing meta table -> ExitRefusal (3).
	conn.ownerErr = errors.New("Table '_dbbox.meta' doesn't exist")
	if err := drv.VerifyOwnership(context.Background(), db, dataDir, "deadbeef0123456789abcdef01234567"); sandbox.ExitCode(err) != sandbox.ExitRefusal {
		t.Fatalf("missing meta table: expected ExitRefusal (3), got %d (%v)", sandbox.ExitCode(err), err)
	}

	// QuiesceAndShutdown(fast=false) runs innodb_fast_shutdown=0 then SHUTDOWN.
	if err := drv.QuiesceAndShutdown(context.Background(), db, false); err != nil {
		t.Fatalf("QuiesceAndShutdown(false) failed: %v", err)
	}
	if len(conn.executed) != 2 || conn.executed[0] != "SET GLOBAL innodb_fast_shutdown = 0" || conn.executed[1] != "SHUTDOWN" {
		t.Fatalf("unexpected SQL sequence for slow quiesce: %v", conn.executed)
	}

	// QuiesceAndShutdown(fast=true) runs SHUTDOWN only.
	conn.executed = nil
	if err := drv.QuiesceAndShutdown(context.Background(), db, true); err != nil {
		t.Fatalf("QuiesceAndShutdown(true) failed: %v", err)
	}
	if len(conn.executed) != 1 || conn.executed[0] != "SHUTDOWN" {
		t.Fatalf("unexpected SQL sequence for fast quiesce: %v", conn.executed)
	}
}

// --- 8. Golden Template Scrubbing, Caching & Incomplete Rebuild Tests ---

type stubTemplateDriver struct {
	mysqlDriver
	initCalls int
	onInit    func(tplDataDir string) error
}

func (s *stubTemplateDriver) InitGoldenTemplate(_ context.Context, _, tplDataDir string, _ TemplateConfig) error {
	s.initCalls++
	if s.onInit != nil {
		return s.onInit(tplDataDir)
	}
	return nil
}

func TestEnsureGoldenTemplate_ScrubCacheHitAndIncompleteWipe(t *testing.T) {
	layout := testLayout(t)
	spec := sandbox.EngineSpec{Family: "mysql", Version: "8.4.4"}
	cfg := TemplateConfig{LCTN: 1, Version: "8.4.4"}
	key := TemplateCacheKey("mysql", "8.4.4", 1)

	// Confirm Tier 3 lock path sits strictly outside the wiped template dir.
	lockPath := layout.TemplateLockPath(key)
	tplDir := filepath.Join(layout.TemplatesDir(), key)
	if isContainedPath(tplDir, lockPath) {
		t.Fatalf("template lock %q must be outside template dir %q", lockPath, tplDir)
	}

	// Seed an incomplete template dir WITHOUT .made sentinel (including a stale leftover file).
	staleFile := filepath.Join(tplDir, "data", "stale-partial.tmp")
	if err := os.MkdirAll(filepath.Dir(staleFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staleFile, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}

	drv := &stubTemplateDriver{
		onInit: func(tplDataDir string) error {
			// Verify incomplete dir was wiped before InitGoldenTemplate ran.
			if _, err := os.Stat(staleFile); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("expected stale file %q to be wiped before rebuild", staleFile)
			}
			// Emit realistic initialized files + files that MUST be scrubbed.
			files := map[string]string{
				"ibdata1":        "innodb-system",
				"mysql.ibd":      "mysql-dd",
				"auto.cnf":       "[auto]\nserver-uuid=11111111-1111-1111-1111-111111111111\n",
				"ca.pem":         "cert",
				"server-key.pem": "key",
				"mysqld.pid":     "1234",
				"mysqld.err":     "log",
				"my.ini":         "[mysqld]\n",
			}
			for name, content := range files {
				if err := os.WriteFile(filepath.Join(tplDataDir, name), []byte(content), 0o600); err != nil {
					return err
				}
			}
			return nil
		},
	}

	tplDataDir, err := EnsureGoldenTemplate(context.Background(), layout, drv, "/fake/basedir", spec, cfg)
	if err != nil {
		t.Fatalf("EnsureGoldenTemplate failed: %v", err)
	}
	if drv.initCalls != 1 {
		t.Fatalf("initCalls = %d, want 1", drv.initCalls)
	}
	if !isRegularFile(filepath.Join(tplDir, ".made")) {
		t.Fatalf("expected .made sentinel at %q", filepath.Join(tplDir, ".made"))
	}

	// Kept database files MUST remain.
	for _, keep := range []string{"ibdata1", "mysql.ibd"} {
		if _, err := os.Stat(filepath.Join(tplDataDir, keep)); err != nil {
			t.Errorf("expected %q to be preserved in golden template: %v", keep, err)
		}
	}

	// Scrubbed files MUST be deleted.
	for _, scrub := range []string{"auto.cnf", "ca.pem", "server-key.pem", "mysqld.pid", "mysqld.err", "my.ini"} {
		if _, err := os.Stat(filepath.Join(tplDataDir, scrub)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected %q to be scrubbed from golden template, err=%v", scrub, err)
		}
	}

	// Second call MUST hit .made cache without calling InitGoldenTemplate again.
	tplDataDir2, err := EnsureGoldenTemplate(context.Background(), layout, drv, "/fake/basedir", spec, cfg)
	if err != nil {
		t.Fatalf("second EnsureGoldenTemplate failed: %v", err)
	}
	if tplDataDir2 != tplDataDir || drv.initCalls != 1 {
		t.Fatalf("expected cache hit with initCalls=1, got dir=%q calls=%d", tplDataDir2, drv.initCalls)
	}
}

// --- 9. OS Preflight Diagnostics Tests ---

func TestPreflightDiagnostics_LinuxDarwinWindows(t *testing.T) {
	ubuntu24 := "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"
	ubuntu22 := "ID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\n"
	debian13 := "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n"
	fedora := "ID=fedora\nVERSION_ID=40\n"

	// Ubuntu 24.04 & Debian 13 -> libaio1t64
	if d := DiagnoseLinuxOutput(127, "mysqld: error while loading shared libraries: libaio.so.1: cannot open shared object file", ubuntu24); d == nil || d.Reason != sandbox.ReasonMissingLibrary || !strings.Contains(d.Remediation, "libaio1t64") {
		t.Errorf("Ubuntu 24.04 libaio diag = %+v, want libaio1t64", d)
	}
	if d := DiagnoseLinuxOutput(127, "error while loading shared libraries: libaio.so.1", debian13); d == nil || !strings.Contains(d.Remediation, "libaio1t64") {
		t.Errorf("Debian 13 libaio diag = %+v, want libaio1t64", d)
	}
	// Ubuntu 22.04 -> libaio1
	if d := DiagnoseLinuxOutput(127, "error while loading shared libraries: libaio.so.1", ubuntu22); d == nil || !strings.Contains(d.Remediation, "libaio1") || strings.Contains(d.Remediation, "apt-get install -y libaio1t64") {
		t.Errorf("Ubuntu 22.04 libaio diag = %+v, want libaio1", d)
	}
	// Fedora -> dnf libaio
	if d := DiagnoseLinuxOutput(127, "libaio.so.1: cannot open shared object file", fedora); d == nil || !strings.Contains(d.Remediation, "dnf install -y libaio") {
		t.Errorf("Fedora libaio diag = %+v", d)
	}

	// MariaDB libsystemd.so.0
	if d := DiagnoseLinuxOutput(127, "mariadbd: error while loading shared libraries: libsystemd.so.0: cannot open shared object file", ubuntu24); d == nil || d.Reason != sandbox.ReasonMissingLibrary || !strings.Contains(d.Remediation, "libsystemd0") {
		t.Errorf("Ubuntu libsystemd diag = %+v", d)
	}
	if d := DiagnoseLinuxOutput(127, "libsystemd.so.0: cannot open shared object file", fedora); d == nil || !strings.Contains(d.Remediation, "systemd-libs") {
		t.Errorf("Fedora libsystemd diag = %+v", d)
	}

	// libncurses / libtinfo, libnuma.so.1, GLIBC_
	if d := DiagnoseLinuxOutput(127, "libtinfo.so.6: cannot open shared object file", ubuntu24); d == nil || d.Reason != sandbox.ReasonMissingLibrary {
		t.Errorf("libtinfo diag = %+v", d)
	}
	if d := DiagnoseLinuxOutput(127, "libnuma.so.1: cannot open shared object file", ubuntu24); d == nil || d.Reason != sandbox.ReasonMissingLibrary || !strings.Contains(d.Remediation, "libnuma1") {
		t.Errorf("libnuma diag = %+v", d)
	}
	if d := DiagnoseLinuxOutput(1, "/lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.28' not found", ubuntu22); d == nil || d.Reason != sandbox.ReasonMissingLibrary {
		t.Errorf("GLIBC diag = %+v", d)
	}

	// macOS quarantine xattr detection
	if d := DiagnoseDarwinOutput(137, "", "/Users/dev/mysql/bin/mysqld", true); d == nil || !strings.Contains(d.Remediation, "xattr -dr com.apple.quarantine") {
		t.Errorf("macOS quarantine diag = %+v", d)
	}

	// Windows 0xC0000135 & 0xC000007B VC++ Redistributable
	exitDLL := int(int32(-1073741515)) // 0xC0000135
	if d := DiagnoseWindowsExit(exitDLL, ""); d == nil || d.Reason != sandbox.ReasonMissingLibrary || !strings.Contains(d.Remediation, "Visual C++") {
		t.Errorf("Windows 0xC0000135 diag = %+v", d)
	}
	exitImg := int(int32(-1073741701)) // 0xC000007B
	if d := DiagnoseWindowsExit(exitImg, ""); d == nil || d.Reason != sandbox.ReasonMissingLibrary {
		t.Errorf("Windows 0xC000007B diag = %+v", d)
	}

	// Port conflict classification
	drv, _ := DriverFor("mysql")
	portDiag := drv.ClassifyStartupError(1, "[ERROR] Can't start server: Bind on TCP/IP port: Address already in use")
	if portDiag == nil || portDiag.Reason != sandbox.ReasonPortInUse || !portDiag.Retryable {
		t.Errorf("port conflict diag = %+v, want retryable PORT_CONFLICT", portDiag)
	}
}

func TestDriverFor_UnsupportedFamily(t *testing.T) {
	if _, err := DriverFor("postgres"); sandbox.ExitCode(err) != sandbox.ExitUsage {
		t.Fatalf("expected ExitUsage (2) for unknown family, got %d (%v)", sandbox.ExitCode(err), err)
	}
}

func TestManager_OfflineEnvVarsAndResumableDownload(t *testing.T) {
	// Verify DBBOX_OFFLINE=1 fails closed with 0 HTTP.
	t.Run("DBBOX_OFFLINE", func(t *testing.T) {
		t.Setenv("DBBOX_OFFLINE", "1")

		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		mgr := &Manager{
			Layout:     testLayout(t),
			HTTPClient: srv.Client(),
			GOOS:       runtime.GOOS,
			GOARCH:     runtime.GOARCH,
			Manifest: &Manifest{
				SchemaVersion: 1,
				Engines: map[string]EngineSeries{
					"mysql@8.4": {
						Family:         "mysql",
						Series:         "8.4",
						DefaultVersion: "8.4.4",
						Platforms: map[string]ManifestEntry{
							runtime.GOOS + "/" + runtime.GOARCH: {
								Version:   "8.4.4",
								URL:       srv.URL + "/mysql-8.4.4.zip",
								Format:    "zip",
								SHA256:    strings.Repeat("b", 64),
								SizeBytes: 64,
							},
						},
					},
				},
			},
			detectSystemHook: func(Driver, sandbox.EngineSpec) (string, bool) { return "", false },
		}

		_, err := mgr.Resolve(context.Background(), sandbox.EngineSpec{Family: "mysql", Version: "8.4"}, "")
		if sandbox.ExitCode(err) != sandbox.ExitRuntime {
			t.Fatalf("expected ExitRuntime (1), got %d (%v)", sandbox.ExitCode(err), err)
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 HTTP hits when DBBOX_OFFLINE=1, got %d", hits.Load())
		}
	})

	// Verify resumable .part download sends Range header, handles 206 Partial Content,
	// and verifies the full SHA-256 across the resumed prefix + tail.
	t.Run("resumable_part_download", func(t *testing.T) {
		mockBin := buildMockVersionBinary(t)
		mockBinBytes, err := os.ReadFile(mockBin)
		if err != nil {
			t.Fatal(err)
		}
		serverRel := "mysql-8.4.4/bin/mysqld"
		verRel := "mysql-8.4.4/bin/mysqld.ver"
		if runtime.GOOS == "windows" {
			serverRel = "mysql-8.4.4/bin/mysqld.exe"
			verRel = "mysql-8.4.4/bin/mysqld.exe.ver"
		}
		zipBytes := writeZipFile(t, filepath.Join(t.TempDir(), "resumable.zip"), []archiveEntry{
			{Name: serverRel, Body: mockBinBytes, Mode: 0o755},
			{Name: verRel, Body: []byte("mysqld  Ver 8.4.4 for Test on amd64 (MySQL Community Server - GPL)\n"), Mode: 0o644},
		})
		goodSHA := sha256Hex(zipBytes)
		splitAt := len(zipBytes) / 2

		layout := testLayout(t)
		if err := os.MkdirAll(layout.DownloadsDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		partPath := filepath.Join(layout.DownloadsDir(), goodSHA+".part")
		if err := os.WriteFile(partPath, zipBytes[:splitAt], 0o644); err != nil {
			t.Fatal(err)
		}

		var gotRange string
		var gotAcceptEncoding string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotRange = r.Header.Get("Range")
			gotAcceptEncoding = r.Header.Get("Accept-Encoding")
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", splitAt, len(zipBytes)-1, len(zipBytes)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(zipBytes[splitAt:])
		}))
		defer srv.Close()

		mgr := &Manager{
			Layout:     layout,
			HTTPClient: srv.Client(),
			GOOS:       runtime.GOOS,
			GOARCH:     runtime.GOARCH,
			Manifest: &Manifest{
				SchemaVersion: 1,
				Engines: map[string]EngineSeries{
					"mysql@8.4": {
						Family:         "mysql",
						Series:         "8.4",
						DefaultVersion: "8.4.4",
						Platforms: map[string]ManifestEntry{
							runtime.GOOS + "/" + runtime.GOARCH: {
								Version:   "8.4.4",
								URL:       srv.URL + "/mysql-8.4.4.zip",
								Format:    "zip",
								SHA256:    goodSHA,
								SizeBytes: int64(len(zipBytes)),
							},
						},
					},
				},
			},
			detectSystemHook: func(Driver, sandbox.EngineSpec) (string, bool) { return "", false },
		}

		res, err := mgr.Resolve(context.Background(), sandbox.EngineSpec{Family: "mysql", Version: "8.4"}, "")
		if err != nil {
			t.Fatalf("resumable download failed: %v", err)
		}
		wantRange := fmt.Sprintf("bytes=%d-", splitAt)
		if gotRange != wantRange {
			t.Fatalf("Range header = %q, want %q", gotRange, wantRange)
		}
		if gotAcceptEncoding != "identity" {
			t.Fatalf("Accept-Encoding = %q, want identity", gotAcceptEncoding)
		}
		if res.Source != "downloaded" {
			t.Fatalf("Source = %q, want downloaded", res.Source)
		}
	})
}

func TestManager_MariaDBSystemOnlyAndDetectSystemInstall(t *testing.T) {
	// On darwin/arm64 with no local MariaDB, Resolve must fail closed with
	// ExitRuntime (1), zero HTTP traffic, and Homebrew remediation.
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	mgr := &Manager{
		Layout:           testLayout(t),
		HTTPClient:       srv.Client(),
		GOOS:             "darwin",
		GOARCH:           "arm64",
		detectSystemHook: func(Driver, sandbox.EngineSpec) (string, bool) { return "", false },
	}
	_, err := mgr.Resolve(context.Background(), sandbox.EngineSpec{Family: "mariadb", Version: "11.8"}, "")
	if sandbox.ExitCode(err) != sandbox.ExitRuntime {
		t.Fatalf("expected ExitRuntime (1) for absent system-only MariaDB, got %d (%v)", sandbox.ExitCode(err), err)
	}
	if got := sandbox.ReasonOf(err); got != sandbox.ReasonEngineNotFound {
		t.Errorf("reason %q, want engine_not_found", got)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests for system_only MariaDB, got %d", hits.Load())
	}
	if !strings.Contains(err.Error(), "brew install mariadb@11.8") {
		t.Fatalf("expected Homebrew remediation, got: %v", err)
	}

	// Verify DetectSystemInstall discovers matching MariaDB and rejects MySQL impersonation.
	tmp := t.TempDir()
	mysqlDir := filepath.Join(tmp, "mysql-fake")
	mariaDir := filepath.Join(tmp, "mariadb-real")
	mysqlExe := filepath.Join(mysqlDir, "bin", "mysqld")
	mariaExe := filepath.Join(mariaDir, "bin", "mariadbd")
	if runtime.GOOS == "windows" {
		mysqlExe += ".exe"
		mariaExe += ".exe"
	}
	installMockBinary(t, mysqlExe, "mysqld  Ver 8.4.4 for Test on amd64 (MySQL Community Server - GPL)")
	installMockBinary(t, mariaExe, "mariadbd  Ver 11.8.2-MariaDB for Test on amd64 (MariaDB Server)")

	drv := &mariadbDriver{
		goos:              runtime.GOOS,
		systemSearchPaths: []string{mysqlDir, mariaDir},
	}
	foundDir, ok := drv.DetectSystemInstall(sandbox.EngineSpec{Family: "mariadb", Version: "11.8"})
	if !ok || filepath.Clean(foundDir) != filepath.Clean(mariaDir) {
		t.Fatalf("DetectSystemInstall = (%q, %v), want (%q, true)", foundDir, ok, mariaDir)
	}
}

func TestValidateHostCompat_CrossOS(t *testing.T) {
	winDrv := &mysqlDriver{goos: "windows"}
	if err := winDrv.ValidateHostCompat(sandbox.Instance{Database: "app", LCTN: 0, RAM: "64M", Timezone: "+00:00"}, false); sandbox.ExitCode(err) != sandbox.ExitRefusal {
		t.Fatalf("Windows lctn=0: expected ExitRefusal (3), got %d (%v)", sandbox.ExitCode(err), err)
	}
	if err := winDrv.ValidateHostCompat(sandbox.Instance{Database: "app", LCTN: 1, RAM: "64M", Timezone: "+00:00"}, false); err != nil {
		t.Fatalf("Windows lctn=1 failed: %v", err)
	}

	linDrv := &mariadbDriver{goos: "linux"}
	if err := linDrv.ValidateHostCompat(sandbox.Instance{Database: "app", LCTN: 2, RAM: "64M", Timezone: "+00:00"}, true); sandbox.ExitCode(err) != sandbox.ExitRefusal {
		t.Fatalf("Linux case-sensitive lctn=2: expected ExitRefusal (3), got %d (%v)", sandbox.ExitCode(err), err)
	}
	if err := linDrv.ValidateHostCompat(sandbox.Instance{Database: "app", LCTN: 0, RAM: "64M", Timezone: "+00:00"}, true); err != nil {
		t.Fatalf("Linux case-sensitive lctn=0 failed: %v", err)
	}

	macDrv := &mysqlDriver{goos: "darwin"}
	if err := macDrv.ValidateHostCompat(sandbox.Instance{Database: "app", LCTN: 0, RAM: "64M", Timezone: "+00:00"}, false); sandbox.ExitCode(err) != sandbox.ExitRefusal {
		t.Fatalf("macOS case-insensitive lctn=0: expected ExitRefusal (3), got %d (%v)", sandbox.ExitCode(err), err)
	}
	if err := macDrv.ValidateHostCompat(sandbox.Instance{Database: "app", LCTN: 2, RAM: "64M", Timezone: "+00:00"}, false); err != nil {
		t.Fatalf("macOS case-insensitive lctn=2 failed: %v", err)
	}
}

func TestEnsureGoldenTemplate_InitFailureCleansUp(t *testing.T) {
	layout := testLayout(t)
	spec := sandbox.EngineSpec{Family: "mysql", Version: "8.4.4"}
	cfg := TemplateConfig{LCTN: 1, Version: "8.4.4"}
	key := TemplateCacheKey("mysql", "8.4.4", 1)
	tplDir := filepath.Join(layout.TemplatesDir(), key)

	drv := &stubTemplateDriver{
		onInit: func(tplDataDir string) error {
			_ = os.WriteFile(filepath.Join(tplDataDir, "partial.ibd"), []byte("partial"), 0o600)
			return sandbox.NewExitError(sandbox.ExitRuntime, "simulated init failure", nil)
		},
	}

	_, err := EnsureGoldenTemplate(context.Background(), layout, drv, "/fake/basedir", spec, cfg)
	if err == nil {
		t.Fatal("expected init failure, got nil")
	}
	if _, statErr := os.Stat(tplDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected failed template directory %q to be cleaned up, statErr=%v", tplDir, statErr)
	}
}

func TestVerifyCached_DetectsUnverifiedEntry(t *testing.T) {
	layout := testLayout(t)
	brokenDir := filepath.Join(layout.EnginesDir(), EngineCacheKey("mysql", "8.4.4", runtime.GOOS, runtime.GOARCH))
	if err := os.MkdirAll(filepath.Join(brokenDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	mgr := &Manager{Layout: layout}
	_, err := mgr.VerifyCached(context.Background())
	if sandbox.ExitCode(err) != sandbox.ExitIntegrity {
		t.Fatalf("expected ExitIntegrity (5) for unverified cached engine, got %d (%v)", sandbox.ExitCode(err), err)
	}
}

// --- 10. Regression Tests for Chained Symlinks, Hardlinks, Shutdown Disconnects,
//         HTTP 206/416 Recovery, Archive Bombs, and Manifest Deep-Copy ---

func TestExtractArchive_ChainedSymlinkEscapesAndHardlinkContainment(t *testing.T) {
	chainedEscapeEntries := []archiveEntry{
		{Name: "mysql-8.4.4/bin/s0", Typeflag: tar.TypeSymlink, Linkname: ".."},
		{Name: "mysql-8.4.4/bin/s1", Typeflag: tar.TypeSymlink, Linkname: "s0/.."},
		{Name: "mysql-8.4.4/bin/mysqld", Typeflag: tar.TypeSymlink, Linkname: "s1/escape"},
	}

	symlinkRecorder := func(oldname, newname string) error {
		if err := os.Symlink(oldname, newname); err != nil {
			if runtime.GOOS == "windows" {
				return nil
			}
			return err
		}
		return nil
	}

	t.Run("tar_chained_symlink_escape", func(t *testing.T) {
		tmp := t.TempDir()
		arcPath := filepath.Join(tmp, "chained.tar.gz")
		writeTarGZFile(t, arcPath, chainedEscapeEntries)
		dest := filepath.Join(tmp, "out")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		err := extractArchive(context.Background(), arcPath, "tar.gz", dest, symlinkRecorder)
		if err == nil {
			t.Fatal("expected chained tar symlink escape to be rejected, got nil")
		}
		if sandbox.ExitCode(err) != sandbox.ExitRuntime {
			t.Fatalf("expected ExitRuntime (1), got %d (%v)", sandbox.ExitCode(err), err)
		}
	})

	t.Run("zip_chained_symlink_escape", func(t *testing.T) {
		tmp := t.TempDir()
		arcPath := filepath.Join(tmp, "chained.zip")
		writeZipFile(t, arcPath, chainedEscapeEntries)
		dest := filepath.Join(tmp, "out")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		err := extractArchive(context.Background(), arcPath, "zip", dest, symlinkRecorder)
		if err == nil {
			t.Fatal("expected chained zip symlink escape to be rejected, got nil")
		}
		if sandbox.ExitCode(err) != sandbox.ExitRuntime {
			t.Fatalf("expected ExitRuntime (1), got %d (%v)", sandbox.ExitCode(err), err)
		}
	})

	t.Run("symlink_loop_rejected", func(t *testing.T) {
		tmp := t.TempDir()
		arcPath := filepath.Join(tmp, "loop.tar.gz")
		writeTarGZFile(t, arcPath, []archiveEntry{
			{Name: "mysql-8.4.4/bin/a", Typeflag: tar.TypeSymlink, Linkname: "b"},
			{Name: "mysql-8.4.4/bin/b", Typeflag: tar.TypeSymlink, Linkname: "a"},
		})
		dest := filepath.Join(tmp, "out")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		err := extractArchive(context.Background(), arcPath, "tar.gz", dest, symlinkRecorder)
		if err == nil {
			t.Fatal("expected symlink loop to be rejected, got nil")
		}
		if sandbox.ExitCode(err) != sandbox.ExitRuntime {
			t.Fatalf("expected ExitRuntime (1), got %d (%v)", sandbox.ExitCode(err), err)
		}
	})

	t.Run("valid_chained_internal_symlink_allowed", func(t *testing.T) {
		tmp := t.TempDir()
		arcPath := filepath.Join(tmp, "valid-chain.tar.gz")
		writeTarGZFile(t, arcPath, []archiveEntry{
			{Name: "mysql-8.4.4/lib/libfoo.so.1", Body: []byte("lib")},
			{Name: "mysql-8.4.4/lib/libfoo.so", Typeflag: tar.TypeSymlink, Linkname: "libfoo.so.1"},
			{Name: "mysql-8.4.4/bin/foo_link", Typeflag: tar.TypeSymlink, Linkname: "../lib/libfoo.so"},
		})
		dest := filepath.Join(tmp, "out")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := extractArchive(context.Background(), arcPath, "tar.gz", dest, symlinkRecorder); err != nil {
			t.Fatalf("expected valid internal chained symlink to pass, got: %v", err)
		}
	})

	t.Run("tar_hardlink_through_symlink_rejected", func(t *testing.T) {
		tmp := t.TempDir()
		arcPath := filepath.Join(tmp, "hl-symdir.tar.gz")
		writeTarGZFile(t, arcPath, []archiveEntry{
			{Name: "mysql-8.4.4/bin/s0", Typeflag: tar.TypeSymlink, Linkname: ".."},
			{Name: "mysql-8.4.4/bin/hl", Typeflag: tar.TypeLink, Linkname: "mysql-8.4.4/bin/s0/etc"},
		})
		dest := filepath.Join(tmp, "out")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		err := extractArchive(context.Background(), arcPath, "tar.gz", dest, symlinkRecorder)
		if err == nil {
			t.Fatal("expected tar hardlink through symlink ancestor to be rejected, got nil")
		}
		if sandbox.ExitCode(err) != sandbox.ExitRuntime {
			t.Fatalf("expected ExitRuntime (1), got %d (%v)", sandbox.ExitCode(err), err)
		}
	})

	t.Run("tar_hardlink_to_symlink_rejected", func(t *testing.T) {
		tmp := t.TempDir()
		arcPath := filepath.Join(tmp, "hl-tosym.tar.gz")
		writeTarGZFile(t, arcPath, []archiveEntry{
			{Name: "mysql-8.4.4/bin/real", Body: []byte("bin")},
			{Name: "mysql-8.4.4/bin/sym", Typeflag: tar.TypeSymlink, Linkname: "real"},
			{Name: "mysql-8.4.4/bin/hl", Typeflag: tar.TypeLink, Linkname: "mysql-8.4.4/bin/sym"},
		})
		dest := filepath.Join(tmp, "out")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		err := extractArchive(context.Background(), arcPath, "tar.gz", dest, symlinkRecorder)
		if err == nil {
			t.Fatal("expected tar hardlink targeting symlink to be rejected, got nil")
		}
		if sandbox.ExitCode(err) != sandbox.ExitRuntime {
			t.Fatalf("expected ExitRuntime (1), got %d (%v)", sandbox.ExitCode(err), err)
		}
	})

	t.Run("tar_hardlink_to_dir_rejected", func(t *testing.T) {
		tmp := t.TempDir()
		arcPath := filepath.Join(tmp, "hl-todir.tar.gz")
		writeTarGZFile(t, arcPath, []archiveEntry{
			{Name: "mysql-8.4.4/bin/subdir/", Typeflag: tar.TypeDir},
			{Name: "mysql-8.4.4/bin/hl", Typeflag: tar.TypeLink, Linkname: "mysql-8.4.4/bin/subdir"},
		})
		dest := filepath.Join(tmp, "out")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		err := extractArchive(context.Background(), arcPath, "tar.gz", dest, symlinkRecorder)
		if err == nil {
			t.Fatal("expected tar hardlink targeting directory to be rejected, got nil")
		}
		if sandbox.ExitCode(err) != sandbox.ExitRuntime {
			t.Fatalf("expected ExitRuntime (1), got %d (%v)", sandbox.ExitCode(err), err)
		}
	})

	t.Run("tar_hardlink_to_regular_file_allowed", func(t *testing.T) {
		tmp := t.TempDir()
		arcPath := filepath.Join(tmp, "hl-valid.tar.gz")
		writeTarGZFile(t, arcPath, []archiveEntry{
			{Name: "mariadb-11.8.2/bin/mariadbd", Body: []byte("server"), Mode: 0o755},
			{Name: "mariadb-11.8.2/bin/mysqld", Typeflag: tar.TypeLink, Linkname: "mariadb-11.8.2/bin/mariadbd"},
		})
		dest := filepath.Join(tmp, "out")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := extractArchive(context.Background(), arcPath, "tar.gz", dest, symlinkRecorder); err != nil {
			t.Fatalf("expected valid tar hardlink to regular file to pass, got: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(dest, "bin", "mysqld"))
		if err != nil || string(got) != "server" {
			t.Fatalf("hardlinked bin/mysqld = (%q, %v), want (\"server\", nil)", string(got), err)
		}
	})
}

func TestQuiesceAndShutdown_ExpectedDisconnectsVsServerError(t *testing.T) {
	drv, _ := DriverFor("mysql")

	disconnectCases := []struct {
		name string
		err  error
	}{
		{name: "io_eof", err: io.EOF},
		{name: "io_unexpected_eof", err: io.ErrUnexpectedEOF},
		{name: "driver_err_bad_conn", err: driver.ErrBadConn},
		{name: "mysql_err_invalid_conn", err: mysql.ErrInvalidConn},
		{name: "net_err_closed", err: net.ErrClosed},
		{name: "net_op_econnreset", err: &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}},
	}

	for _, tc := range disconnectCases {
		t.Run("shutdown_ok_on_"+tc.name, func(t *testing.T) {
			conn := &mockSQLConnector{
				execErrFn: func(query string) error {
					if query == "SHUTDOWN" {
						return tc.err
					}
					return nil
				},
			}
			db := sql.OpenDB(conn)
			defer db.Close()

			if err := drv.QuiesceAndShutdown(context.Background(), db, false); err != nil {
				t.Fatalf("expected QuiesceAndShutdown to treat %s on SHUTDOWN as success, got: %v", tc.name, err)
			}
		})
	}

	t.Run("server_side_mysql_error_fails_closed", func(t *testing.T) {
		conn := &mockSQLConnector{
			execErrFn: func(query string) error {
				if query == "SHUTDOWN" {
					return &mysql.MySQLError{Number: 1227, Message: "Access denied; you need the SHUTDOWN privilege"}
				}
				return nil
			},
		}
		db := sql.OpenDB(conn)
		defer db.Close()

		err := drv.QuiesceAndShutdown(context.Background(), db, true)
		if err == nil {
			t.Fatal("expected server-side MySQLError on SHUTDOWN to fail, got nil")
		}
		if sandbox.ExitCode(err) != sandbox.ExitRuntime {
			t.Fatalf("expected ExitRuntime (1), got %d (%v)", sandbox.ExitCode(err), err)
		}
	})

	t.Run("disconnect_before_shutdown_fails_closed", func(t *testing.T) {
		conn := &mockSQLConnector{
			execErrFn: func(query string) error {
				if strings.Contains(query, "innodb_fast_shutdown") {
					return io.EOF
				}
				return nil
			},
		}
		db := sql.OpenDB(conn)
		defer db.Close()

		if err := drv.QuiesceAndShutdown(context.Background(), db, false); err == nil {
			t.Fatal("expected io.EOF during innodb_fast_shutdown setup to fail, got nil")
		}
	})
}

func TestDownloadResumable_206BadOffsetAnd416RecoveryAndLimit(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), 64) // 1024 bytes
	wantSHA := sha256Hex(payload)

	t.Run("206_bad_start_offset_restarts_from_zero", func(t *testing.T) {
		layout := testLayout(t)
		if err := os.MkdirAll(layout.DownloadsDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		partPath := filepath.Join(layout.DownloadsDir(), wantSHA+".part")
		if err := os.WriteFile(partPath, payload[:512], 0o644); err != nil {
			t.Fatal(err)
		}

		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := calls.Add(1)
			if n == 1 {
				// Bad Content-Range start (0 instead of 512).
				w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(payload)-1, len(payload)))
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(payload)
				return
			}
			if r.Header.Get("Range") != "" {
				t.Errorf("expected restart request without Range header, got %q", r.Header.Get("Range"))
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		defer srv.Close()

		mgr := &Manager{Layout: layout, HTTPClient: srv.Client()}
		if err := mgr.downloadResumable(context.Background(), srv.URL+"/archive.zip", partPath, int64(len(payload))); err != nil {
			t.Fatalf("expected clean recovery after 206 bad offset, got: %v", err)
		}
		if calls.Load() != 2 {
			t.Fatalf("expected 2 HTTP attempts, got %d", calls.Load())
		}
		if err := verifyFileSHA256(context.Background(), partPath, wantSHA); err != nil {
			t.Fatalf("recovered file SHA-256 failed: %v", err)
		}
	})

	t.Run("206_persistent_bad_offset_deletes_part_and_fails", func(t *testing.T) {
		layout := testLayout(t)
		if err := os.MkdirAll(layout.DownloadsDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		partPath := filepath.Join(layout.DownloadsDir(), wantSHA+".part")
		if err := os.WriteFile(partPath, payload[:256], 0o644); err != nil {
			t.Fatal(err)
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Range", "bytes 10-99/100")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[:90])
		}))
		defer srv.Close()

		mgr := &Manager{Layout: layout, HTTPClient: srv.Client()}
		err := mgr.downloadResumable(context.Background(), srv.URL+"/archive.zip", partPath, int64(len(payload)))
		if sandbox.ExitCode(err) != sandbox.ExitRuntime {
			t.Fatalf("expected ExitRuntime (1), got %d (%v)", sandbox.ExitCode(err), err)
		}
		if _, statErr := os.Stat(partPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected corrupt .part file deleted, statErr=%v", statErr)
		}
	})

	t.Run("416_stale_part_deletes_and_retries_once_from_zero", func(t *testing.T) {
		layout := testLayout(t)
		if err := os.MkdirAll(layout.DownloadsDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		partPath := filepath.Join(layout.DownloadsDir(), wantSHA+".part")
		// Stale .part whose size != server's total (e.g. 900 bytes vs 1024).
		if err := os.WriteFile(partPath, bytes.Repeat([]byte("X"), 900), 0o644); err != nil {
			t.Fatal(err)
		}

		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := calls.Add(1)
			if n == 1 {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(payload)))
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			if r.Header.Get("Range") != "" {
				t.Errorf("expected retry without Range header after 416, got %q", r.Header.Get("Range"))
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		defer srv.Close()

		mgr := &Manager{Layout: layout, HTTPClient: srv.Client()}
		if err := mgr.downloadResumable(context.Background(), srv.URL+"/archive.zip", partPath, 0); err != nil {
			t.Fatalf("expected 416 recovery from offset 0, got: %v", err)
		}
		if calls.Load() != 2 {
			t.Fatalf("expected 2 attempts (416 + 200 retry), got %d", calls.Load())
		}
		if err := verifyFileSHA256(context.Background(), partPath, wantSHA); err != nil {
			t.Fatalf("recovered 416 file SHA-256 failed: %v", err)
		}
	})

	t.Run("416_exact_total_proceeds_without_redownload", func(t *testing.T) {
		layout := testLayout(t)
		if err := os.MkdirAll(layout.DownloadsDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		partPath := filepath.Join(layout.DownloadsDir(), wantSHA+".part")
		if err := os.WriteFile(partPath, payload, 0o644); err != nil {
			t.Fatal(err)
		}

		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(payload)))
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		}))
		defer srv.Close()

		mgr := &Manager{Layout: layout, HTTPClient: srv.Client()}
		if err := mgr.downloadResumable(context.Background(), srv.URL+"/archive.zip", partPath, 0); err != nil {
			t.Fatalf("expected 416 with exact total to succeed, got: %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected 1 attempt, got %d", calls.Load())
		}
		if err := verifyFileSHA256(context.Background(), partPath, wantSHA); err != nil {
			t.Fatalf("SHA-256 failed: %v", err)
		}
	})

	t.Run("download_exceeding_cap_fails_closed", func(t *testing.T) {
		origCap := maxDownloadBytes
		maxDownloadBytes = 256
		t.Cleanup(func() { maxDownloadBytes = origCap })

		layout := testLayout(t)
		if err := os.MkdirAll(layout.DownloadsDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		partPath := filepath.Join(layout.DownloadsDir(), wantSHA+".part")

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload) // 1024 > 256 cap
		}))
		defer srv.Close()

		mgr := &Manager{Layout: layout, HTTPClient: srv.Client()}
		err := mgr.downloadResumable(context.Background(), srv.URL+"/big.zip", partPath, 0)
		if sandbox.ExitCode(err) != sandbox.ExitRuntime {
			t.Fatalf("expected ExitRuntime (1) on oversized download, got %d (%v)", sandbox.ExitCode(err), err)
		}
		if _, statErr := os.Stat(partPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected oversized .part deleted, statErr=%v", statErr)
		}
	})
}

func TestExtractArchive_BoundedDecompressionAndMaxEntries(t *testing.T) {
	t.Run("skipped_entry_counts_toward_decompression_bomb_limit", func(t *testing.T) {
		origMaxBytes := maxArchiveExtractBytes
		maxArchiveExtractBytes = 4096
		t.Cleanup(func() { maxArchiveExtractBytes = origMaxBytes })

		tmp := t.TempDir()
		arcPath := filepath.Join(tmp, "bomb.tar.gz")
		writeTarGZFile(t, arcPath, []archiveEntry{
			{Name: "mysql-8.4.4/mysql-test/zeros.bin", Body: bytes.Repeat([]byte{0}, 16384)},
			{Name: "mysql-8.4.4/bin/mysqld", Body: []byte("ok")},
		})
		dest := filepath.Join(tmp, "out")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		err := extractArchive(context.Background(), arcPath, "tar.gz", dest, nil)
		if sandbox.ExitCode(err) != sandbox.ExitRuntime {
			t.Fatalf("expected ExitRuntime (1) on skipped-file decompression bomb, got %d (%v)", sandbox.ExitCode(err), err)
		}
	})

	t.Run("max_archive_entries_enforced_tar_and_zip", func(t *testing.T) {
		origMaxEntries := maxArchiveEntries
		maxArchiveEntries = 3
		t.Cleanup(func() { maxArchiveEntries = origMaxEntries })

		entries := []archiveEntry{
			{Name: "mysql-8.4.4/bin/f1", Body: []byte("1")},
			{Name: "mysql-8.4.4/bin/f2", Body: []byte("2")},
			{Name: "mysql-8.4.4/bin/f3", Body: []byte("3")},
			{Name: "mysql-8.4.4/bin/f4", Body: []byte("4")},
		}

		tmp := t.TempDir()
		tarPath := filepath.Join(tmp, "many.tar.gz")
		writeTarGZFile(t, tarPath, entries)
		zipPath := filepath.Join(tmp, "many.zip")
		writeZipFile(t, zipPath, entries)

		destTar := filepath.Join(tmp, "out-tar")
		destZip := filepath.Join(tmp, "out-zip")
		_ = os.MkdirAll(destTar, 0o755)
		_ = os.MkdirAll(destZip, 0o755)

		if err := extractArchive(context.Background(), tarPath, "tar.gz", destTar, nil); sandbox.ExitCode(err) != sandbox.ExitRuntime {
			t.Fatalf("tar max entries: expected ExitRuntime (1), got %d (%v)", sandbox.ExitCode(err), err)
		}
		if err := extractArchive(context.Background(), zipPath, "zip", destZip, nil); sandbox.ExitCode(err) != sandbox.ExitRuntime {
			t.Fatalf("zip max entries: expected ExitRuntime (1), got %d (%v)", sandbox.ExitCode(err), err)
		}
	})
}

func TestEmbeddedManifest_DeepCopyIsolation(t *testing.T) {
	m1, err := EmbeddedManifest()
	if err != nil {
		t.Fatalf("EmbeddedManifest #1 failed: %v", err)
	}
	origVer := m1.Engines["mysql@8.4"].Platforms["linux/amd64"].Version

	// Mutate both top-level Engines map and nested Platforms map.
	s := m1.Engines["mysql@8.4"]
	e := s.Platforms["linux/amd64"]
	e.Version = "9.9.9-mutated"
	s.Platforms["linux/amd64"] = e
	delete(m1.Engines, "mariadb@11.8")

	m2, err := EmbeddedManifest()
	if err != nil {
		t.Fatalf("EmbeddedManifest #2 failed: %v", err)
	}
	if got := m2.Engines["mysql@8.4"].Platforms["linux/amd64"].Version; got != origVer {
		t.Fatalf("shared manifest singleton was mutated: got %q, want %q", got, origVer)
	}
	if _, ok := m2.Engines["mariadb@11.8"]; !ok {
		t.Fatal("shared manifest singleton lost mariadb@11.8 after caller deleted it")
	}
}
