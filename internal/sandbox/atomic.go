package sandbox

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

const (
	retryInitialDelay = 50 * time.Millisecond
	retryMaxElapsed   = 3 * time.Second
)

// Windows transient lock/sharing error numbers (checked strictly on Windows).
const (
	winErrAccessDenied     syscall.Errno = 5
	winErrSharingViolation syscall.Errno = 32
	winErrLockViolation    syscall.Errno = 33
	winErrDirNotEmpty      syscall.Errno = 145
)

// AtomicWriteFile writes data to a temporary file in the same directory as
// path (<name>.tmp-<rand>), syncs and closes it, then atomically renames it
// into place using Windows sharing-violation retry backoff.
func AtomicWriteFile(path string, data []byte, mode os.FileMode) error {
	return atomicWrite(path, data, mode, false)
}

// AtomicWriteOwnerFile creates a temp file in the same directory, enforces
// owner-only permissions BEFORE writing any bytes (and again after rename on
// Windows), syncs and closes it, then atomically renames it into place.
func AtomicWriteOwnerFile(path string, data []byte) error {
	return atomicWrite(path, data, 0o600, true)
}

func atomicWrite(path string, data []byte, mode os.FileMode, ownerOnly bool) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	suffix, err := randomHexBytes(6)
	if err != nil {
		return fmt.Errorf("generate temp filename suffix: %w", err)
	}
	tmpPath := filepath.Join(dir, fmt.Sprintf("%s.tmp-%s", base, suffix))

	var f *os.File
	if ownerOnly {
		f, err = createOwnerOnlyTempFile(tmpPath)
		if err != nil {
			return fmt.Errorf("create owner-only temp file %q: %w", tmpPath, err)
		}
	} else {
		f, err = os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return fmt.Errorf("create temp file %q: %w", tmpPath, err)
		}
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = RemoveWithRetry(tmpPath)
		}
	}()

	if len(data) > 0 {
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return fmt.Errorf("write temp file %q: %w", tmpPath, err)
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp file %q: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file %q: %w", tmpPath, err)
	}

	if !ownerOnly && runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, mode); err != nil {
			return fmt.Errorf("chmod temp file %q: %w", tmpPath, err)
		}
	}

	if err := RenameWithRetry(tmpPath, path); err != nil {
		return fmt.Errorf("atomic rename %q -> %q: %w", tmpPath, path, err)
	}
	cleanup = false

	if ownerOnly && runtime.GOOS == "windows" {
		if err := EnforceOwnerOnlyFile(path); err != nil {
			return fmt.Errorf("enforce owner-only permissions after rename on %q: %w", path, err)
		}
	}

	if runtime.GOOS != "windows" {
		if df, err := os.Open(dir); err == nil {
			_ = df.Sync()
			_ = df.Close()
		}
	}
	return nil
}

// RenameWithRetry renames oldPath to newPath with exponential backoff retry on
// transient Windows sharing/access violations (50ms -> 3s).
func RenameWithRetry(oldPath, newPath string) error {
	return retryTransient(retryInitialDelay, retryMaxElapsed, isTransientWinFileErr, func() error {
		return os.Rename(oldPath, newPath)
	})
}

// RemoveWithRetry removes a single file or empty directory with exponential
// backoff retry on transient Windows sharing/access violations (50ms -> 3s).
func RemoveWithRetry(path string) error {
	return retryTransient(retryInitialDelay, retryMaxElapsed, isTransientWinFileErr, func() error {
		return os.Remove(path)
	})
}

// RemoveAllWithRetry recursively removes path with exponential backoff retry on
// transient Windows sharing/access/delete-pending errors (50ms -> 3s).
func RemoveAllWithRetry(path string) error {
	return retryTransient(retryInitialDelay, retryMaxElapsed, isTransientWinRemoveAllErr, func() error {
		return os.RemoveAll(path)
	})
}

// RetryWhileInUse repeats op for up to 3s while it fails because another
// process has the file open. It only waits on Windows.
func RetryWhileInUse(op func() error) error {
	return retryTransient(retryInitialDelay, retryMaxElapsed, isTransientWinFileErr, op)
}

// CheckProgramIdle returns an error while Windows runs the program file path: nobody can
// write to the file then. On other systems it returns nil.
func CheckProgramIdle(path string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err == nil {
		return f.Close()
	}
	if errors.Is(err, winErrSharingViolation) {
		return err
	}
	return nil
}

func isTransientWinFileErr(err error) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	return isTransientWinErrno(err, false)
}

func isTransientWinRemoveAllErr(err error) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	return isTransientWinErrno(err, true)
}

func isTransientWinErrno(err error, includeDirNotEmpty bool) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case winErrSharingViolation, winErrAccessDenied, winErrLockViolation:
		return true
	case winErrDirNotEmpty:
		return includeDirNotEmpty
	default:
		return false
	}
}

func retryTransient(initialDelay, maxElapsed time.Duration, shouldRetry func(error) bool, op func() error) error {
	err := op()
	if err == nil || !shouldRetry(err) {
		return err
	}

	deadline := time.Now().Add(maxElapsed)
	delay := initialDelay
	if delay <= 0 {
		delay = time.Millisecond
	}

	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return err
		}
		sleep := delay
		if sleep > remaining {
			sleep = remaining
		}
		time.Sleep(sleep)

		err = op()
		if err == nil || !shouldRetry(err) {
			return err
		}
		delay *= 2
	}
}

func randomHexBytes(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
