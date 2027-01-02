package manager

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestNewRefusesNewerStateFolder(t *testing.T) {
	root := t.TempDir()
	opts := sandbox.Options{
		CacheDir:   filepath.Join(root, "cache"),
		StateDir:   filepath.Join(root, "s"),
		RuntimeDir: filepath.Join(root, "rt"),
	}
	if _, err := New(opts); err != nil {
		t.Fatalf("New without a state folder: %v", err)
	}
	if err := os.MkdirAll(opts.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	names := filepath.Join(opts.StateDir, "names.json")

	if err := os.WriteFile(names, []byte(`{"schema_version": 2, "names": {}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(opts); !errors.Is(err, sandbox.ErrNewerState) {
		t.Fatalf("New with names.json from a newer version: got %v, want ErrNewerState", err)
	}

	if err := os.WriteFile(names, []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(opts); err != nil {
		t.Fatalf("New must not fail on a damaged names.json: %v", err)
	}
}
