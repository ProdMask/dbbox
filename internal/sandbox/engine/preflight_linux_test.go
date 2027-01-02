package engine

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// linkedEngine builds an engine whose programs need libaio.so.1 (and, when
// numa is set, a libnowhere.so.1 that no system has), and a system folder that has
// libaio only as libaio.so.1t64.
func linkedEngine(t *testing.T, rpath string, numa bool) *Manager {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	for _, dir := range systemLibraryDirs {
		if isRegularFile(filepath.Join(dir, "libaio.so.1")) {
			t.Skip("this system still has libaio under its old name")
		}
	}
	tmp := t.TempDir()
	system := filepath.Join(tmp, "system")
	build := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
			t.Fatalf("cc %v: %v\n%s", args, err, out)
		}
	}
	write := func(name, src string) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := os.MkdirAll(system, 0o755); err != nil {
		t.Fatal(err)
	}
	lib := write("lib.c", "int io_setup(void) { return 0; }\n")
	build("-shared", "-fPIC", "-Wl,-soname,libaio.so.1", "-o", filepath.Join(tmp, "libaio.so"), lib)
	build("-shared", "-fPIC", "-Wl,-soname,libnowhere.so.1", "-o", filepath.Join(tmp, "libnowhere.so"), write("numa.c", "int numa_available(void) { return 0; }\n"))
	build("-shared", "-fPIC", "-Wl,-soname,libaio.so.1t64", "-o", filepath.Join(system, "libaio.so.1t64"), lib)
	bin := filepath.Join(tmp, "mysqld")
	args := []string{"-Wl,--no-as-needed", "-o", bin, write("main.c", `#include <stdio.h>
int main(void) { puts("mysqld  Ver 8.4.4 for Linux on x86_64 (MySQL Community Server - GPL)"); return 0; }
`), "-L" + tmp, "-laio"}
	if numa {
		args = append(args, "-lnowhere")
	}
	if rpath != "" {
		args = append(args, "-Wl,-rpath,"+rpath)
	}
	build(args...)
	body, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	archive := writeZipFile(t, filepath.Join(tmp, "e.zip"), []archiveEntry{
		{Name: "m/bin/mysqld", Body: body, Mode: 0o755},
		{Name: "m/bin/mysql", Body: body, Mode: 0o755},
		{Name: "m/lib/private/libssl.so.3", Body: []byte("x")},
	})

	old := systemLibraryDirs
	systemLibraryDirs = []string{filepath.Join(tmp, "none"), system}
	t.Cleanup(func() { systemLibraryDirs = old })
	return newMockManager(t, archive, serveArchive(archive, new(atomic.Int32)))
}

func TestInstall_FindsRenamedSystemLibrary(t *testing.T) {
	for name, rpath := range map[string]string{
		"program searches lib/private": "$ORIGIN/../lib/private",
		"program has no search path":   "",
	} {
		t.Run(name, func(t *testing.T) {
			m := linkedEngine(t, rpath, false)
			res, err := m.Resolve(context.Background(), mysql84, "")
			if err != nil {
				t.Fatal(err)
			}
			env := sandbox.LibraryPathEnv(res.ServerBin)
			if (rpath == "") != (len(env) == 1) {
				t.Fatalf("LibraryPathEnv = %q", env)
			}
			cmd := exec.Command(res.ServerBin)
			cmd.Env = env
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if _, err := m.VerifyCached(context.Background()); err != nil {
				t.Fatalf("verify after linking: %v", err)
			}

			// The link is needed only after an upgrade of the distribution.
			links, _ := filepath.Glob(filepath.Join(res.BaseDir, "lib", "*", "libaio.so.1"))
			if len(links) == 0 {
				t.Fatal("no link")
			}
			for name, use := range map[string]func() error{
				"new sandbox":      func() error { _, err := m.Resolve(context.Background(), mysql84, ""); return err },
				"existing sandbox": func() error { return m.RepairCached(context.Background(), res.Spec) },
				"engine verify":    func() error { _, err := m.VerifyCached(context.Background()); return err },
			} {
				for _, link := range links {
					if err := os.Remove(link); err != nil {
						t.Fatal(err)
					}
				}
				if err := use(); err != nil || !isRegularFile(links[0]) {
					t.Errorf("%s: %v", name, err)
				}
			}
		})
	}
}

func TestInstall_NamesEveryMissingLibrary(t *testing.T) {
	m := linkedEngine(t, "$ORIGIN/../lib/private", true)
	_, err := m.Resolve(context.Background(), mysql84, "")
	if err == nil || !strings.Contains(err.Error(), "missing shared libraries: libnowhere.so.1") {
		t.Fatalf("got %v", err)
	}
	systemLibraryDirs = nil
	if err := os.Remove(filepath.Join(engineDirOf(m), "lib", "private", "libaio.so.1")); err != nil {
		t.Fatal(err)
	}
	_, err = m.Resolve(context.Background(), mysql84, "")
	if err == nil || !strings.Contains(err.Error(), "libaio.so.1, libnowhere.so.1") {
		t.Fatalf("got %v, want both libraries", err)
	}
}

func TestInstall_WarnsWhenOnlyTheClientCannotStart(t *testing.T) {
	m := linkedEngine(t, "", false)
	systemLibraryDirs = nil
	var out bytes.Buffer
	m.Progress = &out
	dir := t.TempDir()
	installMockBinary(t, filepath.Join(dir, "bin", "mysqld"), "")
	client := filepath.Join(dir, "bin", "mysql")
	if _, err := m.Resolve(context.Background(), mysql84, ""); err == nil {
		t.Fatal("the engine starts without its library")
	}
	body, err := os.ReadFile(filepath.Join(engineDirOf(m), "bin", "mysql"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(client, body, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := m.prepareLibraries(context.Background(), dir, filepath.Join(dir, "bin", "mysqld"), client); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "SQL client of this engine cannot start: missing shared libraries: libaio.so.1") {
		t.Fatalf("got %q", out.String())
	}
}

// The user installs a package for the client after dbbox has asked for it.
func TestClientLibraryThatComesLater(t *testing.T) {
	m := linkedEngine(t, "$ORIGIN/../lib/private", false)
	var out bytes.Buffer
	m.Progress = &out
	res, err := m.Resolve(context.Background(), mysql84, "")
	if err != nil {
		t.Fatal(err)
	}
	installed := systemLibraryDirs
	link := filepath.Join(res.BaseDir, "lib", "private", "libaio.so.1")
	// From here on only the client needs the library.
	installMockBinary(t, res.ServerBin, "")
	marker, _ := readMarker(res.BaseDir)
	marker.Files = nil
	if err := writeMarker(res.BaseDir, marker); err != nil {
		t.Fatal(err)
	}
	for name, use := range map[string]func() error{
		"new sandbox":      func() error { _, err := m.Resolve(context.Background(), mysql84, ""); return err },
		"existing sandbox": func() error { return m.RepairCached(context.Background(), res.Spec) },
		"sql":              func() error { return m.EnsureClientStarts(context.Background(), res.ClientBin) },
	} {
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		systemLibraryDirs = nil
		out.Reset()
		if err := use(); err != nil || !strings.Contains(out.String(), "missing shared libraries: libaio.so.1") {
			t.Errorf("%s without the library: %v, %q", name, err, out.String())
		}
		systemLibraryDirs = installed
		out.Reset()
		if err := use(); err != nil || !isRegularFile(link) || out.Len() != 0 {
			t.Errorf("%s with the library: %v, link %v, %q", name, err, isRegularFile(link), out.String())
		}
	}
	if err := m.EnsureClientStarts(context.Background(), filepath.Join(t.TempDir(), "bin", "mysql")); err != nil {
		t.Errorf("a client that is not from the cache: %v", err)
	}
}

func TestGlibcLoader(t *testing.T) {
	if !hasGlibcLoader() && !slices.ContainsFunc([]string{"/lib/ld-musl-x86_64.so.1", "/lib/ld-musl-aarch64.so.1"}, isRegularFile) {
		t.Error("glibc loader not found on a system that is not musl")
	}
}

func TestResolve_StopsBeforeTheDownloadWithoutGlibc(t *testing.T) {
	old := glibcLoaders
	glibcLoaders = map[string]string{runtime.GOARCH: "/no/such/loader"}
	t.Cleanup(func() { glibcLoaders = old })

	var hits atomic.Int32
	m := newMockManager(t, []byte("x"), serveArchive([]byte("x"), &hits))
	for name, call := range map[string]func() error{
		"up":             func() error { _, err := m.Resolve(context.Background(), mysql84, ""); return err },
		"engine install": func() error { _, err := m.Install(context.Background(), mysql84); return err },
	} {
		if err := call(); err == nil || !strings.Contains(err.Error(), "need glibc") || !strings.Contains(err.Error(), "--engine-dir /usr") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d downloads", hits.Load())
	}
	dir := systemServer(t, m, "mysql", "8.4.2")
	if res, err := m.Resolve(context.Background(), mysql84, ""); err != nil || res.BaseDir != dir {
		t.Errorf("with an installed server: %+v, %v", res, err)
	}
}
