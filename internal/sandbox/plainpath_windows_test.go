package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// noShortNames makes the test see a volume without 8.3 names.
func noShortNames(t *testing.T) {
	t.Helper()
	old := shortPathName
	shortPathName = func(path string) (string, error) {
		if _, err := os.Stat(path); err != nil {
			return "", windows.ERROR_FILE_NOT_FOUND
		}
		return path, nil
	}
	t.Cleanup(func() { shortPathName = old })
}

func TestPlainPath(t *testing.T) {
	root := t.TempDir()
	if got, err := PlainPath(filepath.Join(root, "missing", "x.cnf")); err != nil || got != filepath.Join(root, "missing", "x.cnf") {
		t.Errorf("a path with plain letters must stay as it is, got %q, %v", got, err)
	}
	for _, name := range []string{"José", "Σωτήρης", "José García Ñ"} {
		dir := filepath.Join(root, name, "state with spaces")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		plain, err := PlainPath(dir)
		if err != nil {
			t.Skipf("no short names on this volume: %v", err)
		}
		a, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.Stat(plain)
		if err != nil || !os.SameFile(a, b) || hasOtherLetters(plain) {
			t.Errorf("PlainPath(%q) = %q (%v)", dir, plain, err)
		}
		file, err := PlainPath(filepath.Join(dir, "not there yet.log"))
		if err != nil || file != filepath.Join(plain, "not there yet.log") {
			t.Errorf("file that does not exist yet: %q, %v", file, err)
		}
		if err := CheckPlainPath(filepath.Join(root, name, "new", "Ελλάδα", "x")); err != nil {
			t.Errorf("CheckPlainPath of a folder that does not exist yet: %v", err)
		}
		entries, err := os.ReadDir(filepath.Join(root, name))
		if err != nil || len(entries) != 1 {
			t.Errorf("CheckPlainPath left something behind: %v, %v", entries, err)
		}
	}
}

func TestPlainPath_WithoutShortNames(t *testing.T) {
	noShortNames(t)
	root := t.TempDir()
	dir := filepath.Join(root, "Σωτήρης")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, plainErr := PlainPath(dir)
	for what, err := range map[string]error{
		"PlainPath":                        plainErr,
		"CheckPlainPath":                   CheckPlainPath(dir),
		"CheckPlainPath, folder to come":   CheckPlainPath(filepath.Join(root, "Δίσκος", "dbbox")),
		"CheckPlainPath, folder inside it": CheckPlainPath(filepath.Join(dir, "dbbox")),
	} {
		if err == nil || !strings.Contains(err.Error(), `set DBBOX_HOME to a folder with plain letters, for example C:\dbbox`) {
			t.Errorf("%s: want the way out, got %v", what, err)
		}
	}
	if err := CheckPlainPath(filepath.Join(root, "dbbox")); err != nil {
		t.Errorf("plain letters: %v", err)
	}
}
