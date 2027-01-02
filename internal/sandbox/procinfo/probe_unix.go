//go:build unix

package procinfo

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// ProbeDataDir returns nil when no server uses dataDir. A server keeps ibdata1
// locked as long as it runs. Every error except a missing file means "in use".
func ProbeDataDir(dataDir string) error {
	path := filepath.Join(dataDir, "ibdata1")
	var (
		fd  int
		err error
	)
	for {
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("check whether a server uses %q", path), err)
	}
	defer func() { _ = unix.Close(fd) }()

	// F_GETLK only asks. Taking the lock could disturb a server that is starting
	// and another dbbox command that asks at the same time.
	lock := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart}
	for {
		err = unix.FcntlFlock(uintptr(fd), unix.F_GETLK, &lock)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	return lockResult(path, lock, err)
}

func lockResult(path string, lock unix.Flock_t, err error) error {
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("check whether a server uses %q", path), err)
	}
	if lock.Type == unix.F_UNLCK {
		return nil
	}
	if lock.Pid > 0 {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("%q is locked by process %d", path, lock.Pid), nil)
	}
	return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("%q is locked by another process", path), nil)
}
