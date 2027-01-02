//go:build linux

package engine

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

var (
	// glibcLoaders holds the fixed path of the program loader that is built into
	// the vendor programs.
	glibcLoaders = map[string]string{
		"amd64": "/lib64/ld-linux-x86-64.so.2",
		"arm64": "/lib/ld-linux-aarch64.so.1",
	}

	multiarchDir      = map[string]string{"amd64": "x86_64-linux-gnu", "arm64": "aarch64-linux-gnu"}[runtime.GOARCH]
	systemLibraryDirs = []string{"/usr/lib/" + multiarchDir, "/lib/" + multiarchDir, "/usr/lib64", "/lib64", "/usr/lib", "/lib"}

	// compatLibraries lists names under which newer distributions ship a library
	// that still has all functions the vendor programs use: libaio only got a new
	// name, and of ncurses the clients use the termcap functions.
	compatLibraries = map[string][]string{
		"libaio.so.1":     {"libaio.so.1t64"},
		"libncurses.so.5": {"libncurses.so.6", "libncursesw.so.6"},
		"libncurses.so.6": {"libncursesw.so.6"},
		"libtinfo.so.5":   {"libtinfo.so.6", "libncursesw.so.6"},
	}
)

func diagnosePlatformStartup(exitCode int, output, binPath string) *sandbox.DiagnosedError {
	osReleaseBytes, _ := os.ReadFile("/etc/os-release")
	if binPath != "" && strings.Contains(output, "shared librar") {
		// The loader stops at the first missing library. Name all of them.
		missing := missingLibraries(context.Background(), binPath)
		if client, ok := locateClientBinaryForOS(basedirFromBinaryPath(binPath), "mariadb", "linux"); ok {
			missing = append(missing, missingLibraries(context.Background(), client)...)
		}
		output += notFoundLines(missing)
	}
	return DiagnoseLinuxOutput(exitCode, output, string(osReleaseBytes))
}

func notFoundLines(libs []string) string {
	var b strings.Builder
	for _, lib := range libs {
		b.WriteString("\n" + lib + " => not found")
	}
	return b.String()
}

func hasGlibcLoader() bool {
	loader, known := glibcLoaders[runtime.GOARCH]
	return !known || isRegularFile(loader)
}

// missingLibraries asks the loader which libraries a program needs and cannot
// find. With this variable set the loader prints the list and ends before the
// program starts.
func missingLibraries(ctx context.Context, bin string) []string {
	out, _ := runCommandWithDrain(ctx, bin, []string{"--version"}, versionProbeTimeout, "LD_TRACE_LOADED_OBJECTS=1")
	return parseMissingLibraries(out.Combined)
}

func librariesMissing(ctx context.Context, bin string) bool {
	return len(missingLibraries(ctx, bin)) > 0
}

// prepareLibraries links system libraries with another name into the engine, so
// that its programs find them without root rights.
func (m *Manager) prepareLibraries(ctx context.Context, dir, serverBin, clientBin string) error {
	missing := func() []string {
		libs := missingLibraries(ctx, serverBin)
		if clientBin != "" {
			libs = append(libs, missingLibraries(ctx, clientBin)...)
		}
		return libs
	}
	// The MySQL programs search lib/private (RPATH). Others need LD_LIBRARY_PATH,
	// which sandbox.LibraryPathEnv sets once the second folder exists.
	for _, sub := range []string{"lib/private", sandbox.CompatLibDir} {
		libDir := filepath.Join(dir, filepath.FromSlash(sub))
		if sub != sandbox.CompatLibDir && !isExistingDir(libDir) {
			continue
		}
		for _, lib := range missing() {
			target := findSystemLibrary(compatLibraries[lib])
			if target == "" {
				continue
			}
			if err := os.MkdirAll(libDir, 0o755); err != nil {
				return sandbox.NewExitError(sandbox.ExitRuntime, "create library folder", err)
			}
			link := filepath.Join(libDir, lib)
			_ = os.Remove(link)
			if err := os.Symlink(target, link); err != nil {
				return sandbox.NewExitError(sandbox.ExitRuntime, "link system library", err)
			}
		}
	}
	if clientBin != "" && len(missingLibraries(ctx, serverBin)) == 0 {
		// The server runs without them, so this is only a warning.
		if diag := diagnosePlatformStartup(0, notFoundLines(missingLibraries(ctx, clientBin)), ""); diag != nil {
			m.notef("warning: the SQL client of this engine cannot start: %s", diag.Error())
		}
	}
	return nil
}

func findSystemLibrary(names []string) string {
	for _, name := range names {
		if i := slices.IndexFunc(systemLibraryDirs, func(dir string) bool { return isRegularFile(filepath.Join(dir, name)) }); i >= 0 {
			return filepath.Join(systemLibraryDirs[i], name)
		}
	}
	return ""
}
