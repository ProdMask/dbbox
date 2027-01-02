package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRuntimeStateOfAnotherFolder(t *testing.T) {
	root := t.TempDir()
	layout := Layout{StateDir: filepath.Join(root, "s")}
	const id = "abcd2345"
	own, other := layout.DataDir(id), filepath.Join(root, "original", "data")
	for _, dir := range []string{own, other} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sameFolder := own + string(filepath.Separator) + "."
	if link := filepath.Join(root, "link"); os.Symlink(layout.StateDir, link) == nil {
		sameFolder = Layout{StateDir: link}.DataDir(id)
	}
	for name, tc := range map[string]struct {
		dataDir string
		copied  bool
	}{
		"its own":               {own, false},
		"its own, another path": {sameFolder, false},
		"none":                  {"", false},
		"moved":                 {filepath.Join(root, "before", "data"), false},
		"copied":                {other, true},
	} {
		if err := WriteRuntimeState(layout.RuntimeJSONPath(id), RuntimeState{State: StateRunning, DataDir: tc.dataDir, DBPID: 7}); err != nil {
			t.Fatal(err)
		}
		rt, err := LoadRuntimeState(layout, id)
		if errors.Is(err, ErrCopied) != tc.copied || errors.Is(err, os.ErrNotExist) != tc.copied || rt.DBPID != 7 {
			t.Errorf("%s: %+v, %v", name, rt, err)
		}
	}
}
