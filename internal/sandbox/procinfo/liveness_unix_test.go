//go:build unix

package procinfo

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Only a missing file or a lock that nobody holds means that the folder is free.
func TestProbeFailsClosed(t *testing.T) {
	free := unix.Flock_t{Type: unix.F_UNLCK}
	held := unix.Flock_t{Type: unix.F_WRLCK, Pid: 7}
	for _, tc := range []struct {
		name string
		lock unix.Flock_t
		err  error
		free bool
	}{
		{"nobody holds it", free, nil, true},
		{"held", held, nil, false},
		{"locks not supported", held, unix.ENOLCK, false},
		{"not permitted", held, unix.EPERM, false},
		{"lock service gone", free, unix.EIO, false},
	} {
		if err := lockResult("ibdata1", tc.lock, tc.err); (err == nil) != tc.free {
			t.Errorf("%s: got %v, want free=%v", tc.name, err, tc.free)
		}
	}

	dir := t.TempDir()
	if err := os.Symlink("nowhere", filepath.Join(dir, "ibdata1")); err != nil {
		t.Fatal(err)
	}
	if err := ProbeDataDir(dir); !errors.Is(err, unix.ELOOP) {
		t.Errorf("ibdata1 is a link: got %v, want ELOOP", err)
	}
}
