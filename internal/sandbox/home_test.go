package sandbox

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func onlyOwnerMayEnter(t *testing.T, dir string) bool {
	t.Helper()
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode().Perm() == 0o700
	}
	protected, sids, user, err := inspectFileDACL(dir)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(sids)
	return protected && slices.Equal(sids, []string{"S-1-5-18", user})
}

func TestCreateHome(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "dbbox")
	layout := Layout{StateDir: filepath.Join(home, "s"), CacheDir: filepath.Join(home, "cache"), RuntimeDir: filepath.Join(root, "run")}
	CreateHome(layout)
	for _, dir := range []string{home, layout.StateDir, layout.CacheDir} {
		if !onlyOwnerMayEnter(t, dir) {
			t.Errorf("others may enter %s", dir)
		}
	}
	if _, err := os.Stat(layout.RuntimeDir); !os.IsNotExist(err) {
		t.Errorf("runtime folder: %v", err)
	}
}

func TestCreateHome_LeavesExistingFoldersAlone(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "shared")
	layout := Layout{StateDir: filepath.Join(home, "s"), CacheDir: filepath.Join(home, "cache")}
	if err := os.MkdirAll(layout.CacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	before := []bool{onlyOwnerMayEnter(t, home), onlyOwnerMayEnter(t, layout.CacheDir)}
	CreateHome(layout)
	after := []bool{onlyOwnerMayEnter(t, home), onlyOwnerMayEnter(t, layout.CacheDir)}
	if before[0] || before[1] || !slices.Equal(before, after) {
		t.Errorf("home and cache owner-only: before %v, after %v, want no change", before, after)
	}
	if !onlyOwnerMayEnter(t, layout.StateDir) {
		t.Error("others may enter the new state folder")
	}
}
