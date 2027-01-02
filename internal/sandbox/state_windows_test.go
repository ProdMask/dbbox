//go:build windows

package sandbox

import (
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Another process that replaces a state file makes a read fail for a moment.
func TestReadersWaitForFileInUse(t *testing.T) {
	dir := t.TempDir()
	rtPath := filepath.Join(dir, "runtime.json")
	if err := WriteRuntimeState(rtPath, RuntimeState{State: StateStopped, Port: 23100}); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(dir, "ctrl.token")
	if err := WriteControlToken(tokenPath, "secret"); err != nil {
		t.Fatal(err)
	}

	for path, read := range map[string]func() error{
		rtPath:    func() error { _, err := ReadRuntimeState(rtPath); return err },
		tokenPath: func() error { _, err := ReadControlToken(tokenPath); return err },
	} {
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			time.Sleep(200 * time.Millisecond)
			_ = windows.CloseHandle(h)
		}()
		if err := read(); err != nil {
			t.Errorf("read while the file is in use: %v", err)
		}
		<-closed
	}
}
