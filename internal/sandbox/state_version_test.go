package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadersRefuseNewerState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	// A later version may also give a known field another type.
	raw := fmt.Sprintf(`{"schema_version": %d, "names": ["changed"], "ports": "changed", "created_at": 5}`, StateSchemaVersion+1)
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	for name, read := range map[string]func() error{
		"names":       func() error { _, err := ReadNamesRegistry(path); return err },
		"ports":       func() error { _, err := ReadPortsRegistry(path); return err },
		"instance":    func() error { _, err := ReadInstance(path); return err },
		"runtime":     func() error { _, err := ReadRuntimeState(path); return err },
		"credentials": func() error { _, err := ReadCredentials(path); return err },
		"intent":      func() error { _, err := ReadRestoreIntent(path); return err },
		"snapshot":    func() error { _, err := ReadSnapshotMeta(path); return err },
	} {
		err := read()
		if err == nil {
			t.Errorf("%s: a file from a newer version was accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), "written by a newer version, please update") || !strings.Contains(err.Error(), fmt.Sprintf("%q", path)) {
			t.Errorf("%s: message must name the file and ask for an update, got %v", name, err)
		}
	}
}
