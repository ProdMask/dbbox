package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestResolveLayoutMakesPathsAbsolute(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("no home directory: %v", err)
	}
	wd := t.TempDir()
	t.Chdir(wd)
	// The temp folder may be reached through a link (macOS).
	if wd, err = os.Getwd(); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name  string
		dbbox string
		cache string
		opts  Options
		want  Layout
	}{
		{
			name:  "relative DBBOX_HOME",
			dbbox: ".dbbox",
			want:  Layout{CacheDir: filepath.Join(wd, ".dbbox", "cache"), StateDir: filepath.Join(wd, ".dbbox", "s")},
		},
		{
			name:  "tilde in DBBOX_HOME",
			dbbox: "~/boxes",
			want:  Layout{CacheDir: filepath.Join(home, "boxes", "cache"), StateDir: filepath.Join(home, "boxes", "s")},
		},
		{
			name:  "tilde alone",
			dbbox: "~",
			want:  Layout{CacheDir: filepath.Join(home, "cache"), StateDir: filepath.Join(home, "s")},
		},
		{
			name:  "relative DBBOX_CACHE",
			dbbox: filepath.Join(wd, "h"),
			cache: "c",
			want:  Layout{CacheDir: filepath.Join(wd, "c"), StateDir: filepath.Join(wd, "h", "s")},
		},
		{
			name: "relative options",
			opts: Options{CacheDir: "c", StateDir: "~/st", RuntimeDir: "./r"},
			want: Layout{CacheDir: filepath.Join(wd, "c"), StateDir: filepath.Join(home, "st"), RuntimeDir: filepath.Join(wd, "r")},
		},
		{
			name:  "name that only starts with a tilde",
			dbbox: "~boxes",
			want:  Layout{CacheDir: filepath.Join(wd, "~boxes", "cache"), StateDir: filepath.Join(wd, "~boxes", "s")},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DBBOX_HOME", tc.dbbox)
			t.Setenv("DBBOX_CACHE", tc.cache)
			got, err := ResolveLayout(tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if got.CacheDir != tc.want.CacheDir || got.StateDir != tc.want.StateDir {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			if tc.want.RuntimeDir != "" && got.RuntimeDir != tc.want.RuntimeDir {
				t.Fatalf("RuntimeDir = %q, want %q", got.RuntimeDir, tc.want.RuntimeDir)
			}
			if !filepath.IsAbs(got.RuntimeDir) {
				t.Fatalf("RuntimeDir %q is not absolute", got.RuntimeDir)
			}
		})
	}
}

func TestResolveLayoutTilde(t *testing.T) {
	home := func() (string, error) { return filepath.Join("base", "dev"), nil }
	noHome := func() (string, error) { return "", errors.New("no home") }

	for _, tc := range []struct{ goos, in, want string }{
		{"linux", "~/x", filepath.Join("base", "dev", "x", "s")},
		{"windows", `~\x`, filepath.Join("base", "dev", "x", "s")},
	} {
		if tc.goos == "windows" && runtime.GOOS != "windows" {
			continue
		}
		l, err := resolveLayout(Options{}, tc.goos, mapGetenv(map[string]string{"DBBOX_HOME": tc.in}), home, 1)
		if err != nil || l.StateDir != tc.want {
			t.Errorf("%s %q: StateDir = %q, %v, want %q", tc.goos, tc.in, l.StateDir, err, tc.want)
		}
	}

	if _, err := resolveLayout(Options{}, "linux", mapGetenv(map[string]string{"DBBOX_HOME": "~/x"}), noHome, 1); err == nil {
		t.Error("a tilde without a known home directory must be an error")
	}
}
