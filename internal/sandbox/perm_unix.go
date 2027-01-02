//go:build unix

package sandbox

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// isOwner reports whether a file belongs to the user uid.
func isOwner(fi os.FileInfo, uid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}

// EnsureOwnerOnlyDir creates path (and any missing parents) and enforces
// owner-only 0700 permissions on path via handle-based syscalls, rejecting
// symlinks and non-directories without path TOCTOU races.
func EnsureOwnerOnlyDir(path string) error {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink at owner-only directory %q", path)
		}
		if !fi.IsDir() {
			return fmt.Errorf("path %q exists and is not a directory", path)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("lstat %q: %w", path, err)
	}

	if err := os.MkdirAll(path, 0o700); err != nil {
		return fmt.Errorf("create owner-only directory %q: %w", path, err)
	}

	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open owner-only directory %q without following symlinks: %w", path, err)
	}
	defer func() { _ = unix.Close(fd) }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat directory %q: %w", path, err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("path %q is not a directory", path)
	}
	euid := uint32(os.Geteuid())
	if st.Uid != euid {
		return fmt.Errorf("directory %q owned by uid %d, expected uid %d", path, st.Uid, euid)
	}
	if err := unix.Fchmod(fd, 0o700); err != nil {
		return fmt.Errorf("fchmod 0700 %q: %w", path, err)
	}

	return VerifyNoSymlinkDir(path)
}

// EnforceOwnerOnlyFile enforces 0600 permissions on an existing regular file
// via handle-based syscalls (O_NOFOLLOW + Fstat + Fchmod), rejecting symlinks,
// directories, FIFOs, sockets, and other non-regular files.
func EnforceOwnerOnlyFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("lstat file %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular file %q (mode %s)", path, fi.Mode())
	}

	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open file %q without following symlinks: %w", path, err)
	}
	defer func() { _ = unix.Close(fd) }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat file %q: %w", path, err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("refusing non-regular file %q", path)
	}
	if err := unix.Fchmod(fd, 0o600); err != nil {
		return fmt.Errorf("fchmod 0600 %q: %w", path, err)
	}
	return nil
}

// VerifyNoSymlinkDir verifies via O_NOFOLLOW + Fstat that path is a real
// directory (not a symlink), owned by the current effective user, with strict
// 0700 permissions.
func VerifyNoSymlinkDir(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open directory %q without following symlinks: %w", path, err)
	}
	defer func() { _ = unix.Close(fd) }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat directory %q: %w", path, err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("path %q is not a directory", path)
	}

	euid := uint32(os.Geteuid())
	if st.Uid != euid {
		return fmt.Errorf("directory %q owned by uid %d, expected uid %d", path, st.Uid, euid)
	}

	perm := uint32(st.Mode) & 0o777
	if perm != 0o700 {
		return fmt.Errorf("directory %q has unsafe permissions %04o, expected 0700", path, perm)
	}
	return nil
}

// createOwnerOnlyTempFile creates a new exclusive file with strict 0600
// permissions enforced on the open file descriptor before any bytes are written.
func createOwnerOnlyTempFile(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Fchmod(fd, 0o600); err != nil {
		_ = unix.Close(fd)
		_ = os.Remove(path)
		return nil, fmt.Errorf("fchmod 0600 temp file %q: %w", path, err)
	}
	return os.NewFile(uintptr(fd), path), nil
}

// inspectFileDACL is a Windows-only test helper stub on Unix platforms.
func inspectFileDACL(_ string) (bool, []string, string, error) {
	return false, nil, "", fmt.Errorf("Windows DACL inspection is not supported on Unix")
}

// grantWorldAccessForTest is a Windows-only test helper stub on Unix platforms.
func grantWorldAccessForTest(_ string) error {
	return fmt.Errorf("Windows DACL mutation is not supported on Unix")
}
