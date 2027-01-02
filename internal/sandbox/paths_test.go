package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func mapGetenv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestResolveLayoutDefaultsAndOverrides(t *testing.T) {
	fakeHome := func() (string, error) { return "/home/dev", nil }
	unsetHome := func() (string, error) { return "", errors.New("HOME unset in container") }

	// Windows default: uses LOCALAPPDATA\dbbox, never TEMP.
	winEnv := map[string]string{
		"LOCALAPPDATA": `C:\Users\dev\AppData\Local`,
		"TEMP":         `C:\Users\dev\AppData\Local\Temp`,
	}
	l, err := resolveLayout(Options{}, "windows", mapGetenv(winEnv), unsetHome, 0)
	if err != nil {
		t.Fatalf("windows default layout: %v", err)
	}
	if strings.Contains(strings.ToLower(l.StateDir), "temp") || strings.Contains(strings.ToLower(l.CacheDir), "temp") {
		t.Fatalf("Windows paths must never use TEMP: %+v", l)
	}
	if !strings.HasSuffix(strings.ReplaceAll(filepath.ToSlash(l.CacheDir), `\`, "/"), "/AppData/Local/dbbox/cache") {
		t.Fatalf("unexpected Windows CacheDir: %q", l.CacheDir)
	}
	if !strings.HasSuffix(strings.ReplaceAll(filepath.ToSlash(l.StateDir), `\`, "/"), "/AppData/Local/dbbox/s") {
		t.Fatalf("unexpected Windows StateDir: %q", l.StateDir)
	}
	if l.RuntimeDir != l.StateDir {
		t.Fatalf("Windows RuntimeDir = %q, want StateDir %q", l.RuntimeDir, l.StateDir)
	}

	// Linux XDG defaults (XDG_CACHE_HOME + XDG_DATA_HOME + XDG_RUNTIME_DIR).
	linuxEnv := map[string]string{
		"XDG_CACHE_HOME":  "/xdg/cache",
		"XDG_DATA_HOME":   "/xdg/data",
		"XDG_RUNTIME_DIR": t.TempDir(),
	}
	l, err = resolveLayout(Options{}, "linux", mapGetenv(linuxEnv), unsetHome, os.Geteuid())
	if err != nil {
		t.Fatalf("linux XDG layout: %v", err)
	}
	if filepath.ToSlash(l.CacheDir) != "/xdg/cache/dbbox" {
		t.Fatalf("Linux CacheDir = %q", l.CacheDir)
	}
	if filepath.ToSlash(l.StateDir) != "/xdg/data/dbbox" {
		t.Fatalf("Linux StateDir = %q", l.StateDir)
	}
	if l.RuntimeDir != filepath.Join(linuxEnv["XDG_RUNTIME_DIR"], "dbbox") {
		t.Fatalf("Linux RuntimeDir = %q", l.RuntimeDir)
	}

	// Linux fallback without XDG env vars (~/.cache/dbbox and ~/.local/share/dbbox).
	l, err = resolveLayout(Options{}, "linux", mapGetenv(map[string]string{}), fakeHome, 1000)
	if err != nil {
		t.Fatalf("linux fallback layout: %v", err)
	}
	if filepath.ToSlash(l.CacheDir) != "/home/dev/.cache/dbbox" {
		t.Fatalf("Linux fallback CacheDir = %q", l.CacheDir)
	}
	if filepath.ToSlash(l.StateDir) != "/home/dev/.local/share/dbbox" {
		t.Fatalf("Linux fallback StateDir = %q", l.StateDir)
	}
	if filepath.ToSlash(l.RuntimeDir) != "/tmp/dbbox-1000" {
		t.Fatalf("Linux fallback RuntimeDir = %q", l.RuntimeDir)
	}

	// macOS defaults.
	macEnv := map[string]string{"TMPDIR": "/var/folders/xx/yy/T"}
	l, err = resolveLayout(Options{}, "darwin", mapGetenv(macEnv), fakeHome, 501)
	if err != nil {
		t.Fatalf("darwin default layout: %v", err)
	}
	if filepath.ToSlash(l.CacheDir) != "/home/dev/Library/Caches/dbbox" {
		t.Fatalf("macOS CacheDir = %q", l.CacheDir)
	}
	if filepath.ToSlash(l.StateDir) != "/home/dev/Library/Application Support/dbbox" {
		t.Fatalf("macOS StateDir = %q", l.StateDir)
	}
	if filepath.ToSlash(l.RuntimeDir) != "/var/folders/xx/yy/T/dbbox" {
		t.Fatalf("macOS RuntimeDir = %q", l.RuntimeDir)
	}

	// DBBOX_HOME and DBBOX_CACHE without HOME.
	homeEnv := map[string]string{
		"DBBOX_HOME":  "/mnt/devdrive/dbbox",
		"DBBOX_CACHE": "/mnt/fastcache",
	}
	l, err = resolveLayout(Options{}, "linux", mapGetenv(homeEnv), unsetHome, 1000)
	if err != nil {
		t.Fatalf("DBBOX_HOME layout: %v", err)
	}
	if filepath.ToSlash(l.StateDir) != "/mnt/devdrive/dbbox/s" {
		t.Fatalf("StateDir = %q, want /mnt/devdrive/dbbox/s", l.StateDir)
	}
	if filepath.ToSlash(l.CacheDir) != "/mnt/fastcache" {
		t.Fatalf("CacheDir = %q, want /mnt/fastcache", l.CacheDir)
	}

	// Explicit Options work in minimal CI containers even when HOME/USERPROFILE is unset.
	for _, goos := range []string{"linux", "darwin", "windows"} {
		l, err = resolveLayout(Options{
			CacheDir:   "/ci/cache",
			StateDir:   "/ci/state",
			RuntimeDir: "/ci/rt",
		}, goos, mapGetenv(map[string]string{}), unsetHome, 0)
		if err != nil {
			t.Fatalf("explicit Options without HOME on %s failed: %v", goos, err)
		}
		if filepath.ToSlash(l.CacheDir) != "/ci/cache" ||
			filepath.ToSlash(l.StateDir) != "/ci/state" ||
			filepath.ToSlash(l.RuntimeDir) != "/ci/rt" {
			t.Fatalf("unexpected explicit layout on %s: %+v", goos, l)
		}
	}

	// Options beat env vars.
	l, err = resolveLayout(Options{CacheDir: "/opt/custom-cache"}, "linux", mapGetenv(map[string]string{"DBBOX_HOME": "/mnt/dbbox"}), unsetHome, 1000)
	if err != nil {
		t.Fatalf("Options override layout: %v", err)
	}
	if filepath.ToSlash(l.StateDir) != "/mnt/dbbox/s" {
		t.Fatalf("StateDir = %q, want /mnt/dbbox/s", l.StateDir)
	}
	if filepath.ToSlash(l.CacheDir) != "/opt/custom-cache" {
		t.Fatalf("CacheDir = %q, want /opt/custom-cache", l.CacheDir)
	}
}

// After "sudo", in a container or in a service the variable can name a folder that is
// not there or not ours.
func TestRuntimeDirThatCannotBeUsed(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	euid := os.Geteuid()
	cases := map[string]struct {
		dir  string
		euid int
	}{"missing": {filepath.Join(dir, "gone"), euid}, "a file": {file, euid}}
	if runtime.GOOS != "windows" {
		cases["of somebody else"] = struct {
			dir  string
			euid int
		}{dir, euid + 1}
	}
	for name, tc := range cases {
		l, err := resolveLayout(Options{StateDir: "s", CacheDir: "c"}, "linux", mapGetenv(map[string]string{"XDG_RUNTIME_DIR": tc.dir}), nil, tc.euid)
		if want := fmt.Sprintf("/tmp/dbbox-%d", tc.euid); err != nil || filepath.ToSlash(l.RuntimeDir) != want {
			t.Errorf("%s: %q, %v, want %q", name, l.RuntimeDir, err, want)
		}
	}
}

// A copy of a state folder has the same IDs, and the runtime folder does not depend
// on the state folder.
func TestSocketNamesBelongToOneStateFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no socket files")
	}
	root, run := t.TempDir(), t.TempDir()
	paths := func(state string) [2]string {
		l := Layout{StateDir: state, RuntimeDir: run}
		s, serr := l.SocketPath("k7x9m2qp")
		c, cerr := l.ControlSocketPath("k7x9m2qp")
		if serr != nil || cerr != nil {
			t.Fatal(serr, cerr)
		}
		for _, p := range []string{s, c} {
			if !regexp.MustCompile(`^k7x9m2qp-[0-9a-f]{8}\.sock$`).MatchString(filepath.Base(p)) {
				t.Errorf("socket file %q", p)
			}
		}
		return [2]string{s, c}
	}
	one, other := paths(filepath.Join(root, "one")), paths(filepath.Join(root, "other"))
	if one == other || paths(filepath.Join(root, "x", "..", "one")+"/") != one {
		t.Errorf("%q and %q", one, other)
	}
}

func TestLayoutPathHelpers(t *testing.T) {
	l := Layout{
		CacheDir:   filepath.Join("root", "cache"),
		StateDir:   filepath.Join("root", "s"),
		RuntimeDir: filepath.Join("root", "rt"),
	}
	id := "k7x9m2qp"

	checks := []struct {
		name string
		got  string
		want string
	}{
		{"GlobalLockPath", l.GlobalLockPath(), filepath.Join("root", "s", "global.lock")},
		{"NamesPath", l.NamesPath(), filepath.Join("root", "s", "names.json")},
		{"PortsPath", l.PortsPath(), filepath.Join("root", "s", "ports.json")},
		{"EngineLockPath", l.EngineLockPath("mysql-8.4"), filepath.Join("root", "cache", "locks", "engine-mysql-8.4.lock")},
		{"TemplateLockPath", l.TemplateLockPath("mysql-8.4-lctn1"), filepath.Join("root", "cache", "locks", "tpl-mysql-8.4-lctn1.lock")},
		{"EnginesDir", l.EnginesDir(), filepath.Join("root", "cache", "engines")},
		{"TemplatesDir", l.TemplatesDir(), filepath.Join("root", "cache", "templates")},
		{"DownloadsDir", l.DownloadsDir(), filepath.Join("root", "cache", "downloads")},
		{"InstanceDir", l.InstanceDir(id), filepath.Join("root", "s", "i", id)},
		{"InstanceLockPath", l.InstanceLockPath(id), filepath.Join("root", "s", "locks", id+".lock")},
		{"InstanceJSONPath", l.InstanceJSONPath(id), filepath.Join("root", "s", "i", id, "instance.json")},
		{"RuntimeJSONPath", l.RuntimeJSONPath(id), filepath.Join("root", "s", "i", id, "runtime.json")},
		{"CredentialsPath", l.CredentialsPath(id), filepath.Join("root", "s", "i", id, "credentials.json")},
		{"ControlTokenPath", l.ControlTokenPath(id), filepath.Join("root", "s", "i", id, "ctrl.token")},
		{"OwnerIDPath", l.OwnerIDPath(id), filepath.Join("root", "s", "i", id, "owner.id")},
		{"RestoreIntentPath", l.RestoreIntentPath(id), filepath.Join("root", "s", "i", id, "restore.intent.json")},
		{"DataDir", l.DataDir(id), filepath.Join("root", "s", "i", id, "data")},
		{"SnapshotsDir", l.SnapshotsDir(id), filepath.Join("root", "s", "i", id, "snapshots")},
		{"SnapshotDir", l.SnapshotDir(id, "seeded"), filepath.Join("root", "s", "i", id, "snapshots", "seeded")},
		{"SnapshotMetaPath", l.SnapshotMetaPath(id, "seeded"), filepath.Join("root", "s", "i", id, "snapshots", "seeded", "snapshot.json")},
		{"LogsDir", l.LogsDir(id), filepath.Join("root", "s", "i", id, "logs")},
		{"ErrorLogPath", l.ErrorLogPath(id), filepath.Join("root", "s", "i", id, "logs", "error.log")},
		{"SupervisorLogPath", l.SupervisorLogPath(id), filepath.Join("root", "s", "i", id, "logs", "supervisor.log")},
		{"LoadLogPath", l.LoadLogPath(id), filepath.Join("root", "s", "i", id, "logs", "load.log")},
		{"TmpDir", l.TmpDir(id), filepath.Join("root", "s", "i", id, "tmp")},
		{"EmptyDir", l.EmptyDir(id), filepath.Join("root", "s", "i", id, "empty")},
	}
	for _, tc := range checks {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
}

func TestSelectUnixSocketPathLengthGuard(t *testing.T) {
	id := "k7x9m2qp"

	for _, subdir := range []string{"s", "c"} {
		// Short runtime dir stays in <RuntimeDir>/<subdir>/<id>.sock.
		base, dir, sock, err := selectUnixSocketPath("/run/user/501/dbbox", subdir, id, 501)
		if err != nil {
			t.Fatalf("short runtime dir (%s) failed: %v", subdir, err)
		}
		if base != "/run/user/501/dbbox" {
			t.Fatalf("base = %q, want /run/user/501/dbbox", base)
		}
		if filepath.ToSlash(dir) != "/run/user/501/dbbox/"+subdir {
			t.Fatalf("dir = %q, want /run/user/501/dbbox/%s", dir, subdir)
		}
		if filepath.ToSlash(sock) != "/run/user/501/dbbox/"+subdir+"/k7x9m2qp.sock" {
			t.Fatalf("sock = %q", sock)
		}
		if len(sock) >= 100 {
			t.Fatalf("expected len(sock) < 100, got %d (%q)", len(sock), sock)
		}

		// Long runtime dir (>= 100 bytes) falls back to /tmp/dbbox-<uid>/<subdir>/<id>.sock.
		longDir := "/var/folders/" + strings.Repeat("a", 85) + "/T/dbbox"
		base, dir, sock, err = selectUnixSocketPath(longDir, subdir, id, 501)
		if err != nil {
			t.Fatalf("long runtime dir fallback (%s) failed: %v", subdir, err)
		}
		if base != "/tmp/dbbox-501" {
			t.Fatalf("fallback base = %q, want /tmp/dbbox-501", base)
		}
		if filepath.ToSlash(dir) != "/tmp/dbbox-501/"+subdir {
			t.Fatalf("fallback dir = %q, want /tmp/dbbox-501/%s", dir, subdir)
		}
		if filepath.ToSlash(sock) != "/tmp/dbbox-501/"+subdir+"/k7x9m2qp.sock" {
			t.Fatalf("fallback sock = %q", sock)
		}
		if len(sock) >= 100 {
			t.Fatalf("fallback sock exceeds 99 bytes: %d", len(sock))
		}
	}

	// On Windows, SocketPath and ControlSocketPath return empty strings without error.
	if runtime.GOOS == "windows" {
		l := Layout{RuntimeDir: t.TempDir()}
		if s, err := l.SocketPath(id); err != nil || s != "" {
			t.Fatalf("Windows SocketPath = (%q, %v), want (\"\", nil)", s, err)
		}
		if s, err := l.ControlSocketPath(id); err != nil || s != "" {
			t.Fatalf("Windows ControlSocketPath = (%q, %v), want (\"\", nil)", s, err)
		}
	} else {
		l := Layout{RuntimeDir: t.TempDir()}
		s, err := l.SocketPath(id)
		if err != nil {
			t.Fatalf("Unix SocketPath failed: %v", err)
		}
		if len(s) >= 100 || !strings.Contains(filepath.ToSlash(s), "/s/"+id+"-") {
			t.Fatalf("unexpected Unix SocketPath: %q", s)
		}
		c, err := l.ControlSocketPath(id)
		if err != nil {
			t.Fatalf("Unix ControlSocketPath failed: %v", err)
		}
		if len(c) >= 100 || !strings.Contains(filepath.ToSlash(c), "/c/"+id+"-") {
			t.Fatalf("unexpected Unix ControlSocketPath: %q", c)
		}
	}
}

func TestProbeFSCaseSensitive(t *testing.T) {
	dir := t.TempDir()
	cs, err := ProbeFSCaseSensitive(dir)
	if err != nil {
		t.Fatalf("ProbeFSCaseSensitive failed: %v", err)
	}
	// Ensure probe cleaned up its temporary file.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected probe directory empty after return, found %d entries", len(entries))
	}
	// Verify the returned bool matches actual filesystem behavior directly.
	pUpper := filepath.Join(dir, "VerifyUpper")
	if err := os.WriteFile(pUpper, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, statErr := os.Lstat(filepath.Join(dir, "verifyupper"))
	wantCS := os.IsNotExist(statErr)
	if cs != wantCS {
		t.Fatalf("ProbeFSCaseSensitive = %v, actual FS case-sensitive = %v", cs, wantCS)
	}
}

func TestDefaultAndValidateLCTN(t *testing.T) {
	intPtr := func(v int) *int { return &v }

	// Case-sensitive FS on Linux/macOS: default 0, allows 0 or 1, forbids 2.
	for _, goos := range []string{"linux", "darwin"} {
		got, err := defaultAndValidateLCTNForOS(nil, true, goos)
		if err != nil || got != 0 {
			t.Fatalf("%s case-sensitive default = (%d, %v), want (0, nil)", goos, got, err)
		}
		for _, allowed := range []int{0, 1} {
			got, err = defaultAndValidateLCTNForOS(intPtr(allowed), true, goos)
			if err != nil || got != allowed {
				t.Fatalf("%s case-sensitive lctn=%d = (%d, %v)", goos, allowed, got, err)
			}
		}
		_, err = defaultAndValidateLCTNForOS(intPtr(2), true, goos)
		assertExitCode(t, err, ExitRefusal)
	}

	// macOS case-insensitive FS: default 2, allows 1 or 2, forbids 0 with ExitRefusal.
	got, err := defaultAndValidateLCTNForOS(nil, false, "darwin")
	if err != nil || got != 2 {
		t.Fatalf("darwin case-insensitive default = (%d, %v), want (2, nil)", got, err)
	}
	for _, allowed := range []int{1, 2} {
		got, err = defaultAndValidateLCTNForOS(intPtr(allowed), false, "darwin")
		if err != nil || got != allowed {
			t.Fatalf("darwin case-insensitive lctn=%d = (%d, %v)", allowed, got, err)
		}
	}
	_, err = defaultAndValidateLCTNForOS(intPtr(0), false, "darwin")
	assertExitCode(t, err, ExitRefusal)

	// Windows: default 1, allows 1 or 2, forbids 0 with ExitRefusal.
	for _, fsCS := range []bool{false, true} {
		got, err := defaultAndValidateLCTNForOS(nil, fsCS, "windows")
		if err != nil || got != 1 {
			t.Fatalf("windows (cs=%v) default = (%d, %v), want (1, nil)", fsCS, got, err)
		}
		for _, allowed := range []int{1, 2} {
			got, err = defaultAndValidateLCTNForOS(intPtr(allowed), fsCS, "windows")
			if err != nil || got != allowed {
				t.Fatalf("windows lctn=%d = (%d, %v)", allowed, got, err)
			}
		}
		_, err = defaultAndValidateLCTNForOS(intPtr(0), fsCS, "windows")
		assertExitCode(t, err, ExitRefusal)
	}

	// Out-of-range values return ExitUsage.
	for _, bad := range []int{-1, 3, 99} {
		_, err := DefaultAndValidateLCTN(intPtr(bad), true)
		assertExitCode(t, err, ExitUsage)
	}
}

func TestCheckWindowsPathLength(t *testing.T) {
	shortDir := `C:\dbbox\s\i\k7x9m2qp`
	if warn := checkWindowsPathLengthForOS(shortDir, "windows"); warn != "" {
		t.Fatalf("expected no warning for short path, got %q", warn)
	}

	longDir := `C:\Users\developer\` + strings.Repeat("nested\\", 15) + `k7x9m2qp`
	if warn := checkWindowsPathLengthForOS(longDir, "windows"); warn == "" {
		t.Fatalf("expected warning for Windows path > 100 bytes (%d bytes)", len(filepath.Join(longDir, "data")))
	}
	if warn := checkWindowsPathLengthForOS(longDir, "linux"); warn != "" {
		t.Fatalf("expected no warning on Linux, got %q", warn)
	}
	if warn := checkWindowsPathLengthForOS(longDir, "darwin"); warn != "" {
		t.Fatalf("expected no warning on macOS, got %q", warn)
	}
}

// Two state folders rarely want the same port, so a sandbox that is stopped for a
// snapshot finds its port free.
func TestPortOffset(t *testing.T) {
	root := t.TempDir()
	offsets := map[int]int{}
	for i := range 20 {
		layout := Layout{StateDir: filepath.Join(root, fmt.Sprint("project", i))}
		offset := layout.PortOffset(900)
		if offset < 0 || offset >= 900 || offset != layout.PortOffset(900) {
			t.Errorf("offset %d", offset)
		}
		offsets[offset]++
	}
	if len(offsets) < 15 {
		t.Errorf("20 folders have only %d places: %v", len(offsets), offsets)
	}
}
