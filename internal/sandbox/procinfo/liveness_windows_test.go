//go:build windows

package procinfo

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A virus scanner or a backup tool holds a file only for a moment.
func TestProbeDataDirWaitsForShortUse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ibdata1")
	if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = f.Close()
	}()
	if err := ProbeDataDir(dir); err != nil {
		t.Fatalf("probe during a short use: %v", err)
	}
}
