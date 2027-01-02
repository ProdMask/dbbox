//go:build unix

package cli

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// openRegularLogNoFollow opens logPath strictly without following symlinks
// (O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK) and verifies via Fstat that the opened
// descriptor refers to a regular file before returning *os.File.
func openRegularLogNoFollow(logPath string) (*os.File, os.FileInfo, error) {
	var (
		fd  int
		err error
	)
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	for {
		fd, err = unix.Open(logPath, flags, 0)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, nil, &os.PathError{Op: "open", Path: logPath, Err: syscall.ENOENT}
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EMLINK) {
			return nil, nil, sandbox.NewExitError(
				sandbox.ExitRefusal,
				fmt.Sprintf("refusing to read log %q: symlink not allowed", logPath),
				err,
			)
		}
		return nil, nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("open log file %q", logPath), err)
	}

	var st unix.Stat_t
	for {
		err = unix.Fstat(fd, &st)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("fstat log file %q", logPath), err)
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, nil, sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("refusing to read log %q: not a regular file", logPath),
			nil,
		)
	}

	// Regular files are safe for blocking reads; clear O_NONBLOCK after S_IFREG check.
	_ = unix.SetNonblock(fd, false)

	f := os.NewFile(uintptr(fd), logPath)
	if f == nil {
		_ = unix.Close(fd)
		return nil, nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("wrap log file descriptor %q", logPath), nil)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("stat log file %q", logPath), err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("refusing to read log %q: not a regular file", logPath),
			nil,
		)
	}
	return f, fi, nil
}
