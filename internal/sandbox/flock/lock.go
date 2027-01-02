// Package flock provides cross-platform advisory/mandatory file locking
// implementing the sandbox three-tier lock hierarchy:
//
//   - Before all others: <state>/locks/name-<name>.lock ("up" while it creates a sandbox of that name; can take minutes)
//   - Tier 1: <state>/global.lock (fast metadata mutations: names.json, ports.json; on Windows also while "go test" and "go run" copy their program)
//   - Tier 2: <state>/locks/<id>.lock (single-instance lifecycle mutations)
//   - Tier 3: <cache>/locks/engine-<key>.lock and tpl-<key>.lock (binary extraction & template init)
//
// Invariant: callers must NEVER acquire a lower-numbered tier while holding a
// higher-numbered tier (e.g., never acquire global.lock while holding instance.lock).
package flock

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// LockOffset is the byte offset locked on Windows via LockFileEx (1 byte at
// offset 4096). Keeping the lock beyond bytes 0..4095 allows diagnostic readers
// to inspect holder PID metadata at offset 0 without hitting ERROR_LOCK_VIOLATION.
const LockOffset int64 = 4096

const (
	maxHolderInfoBytes = 4095
	initialPollDelay   = 10 * time.Millisecond
	maxPollDelay       = 50 * time.Millisecond
)

// FileLock represents an acquired exclusive lock on a file.
// Handles/file descriptors are always opened non-inheritable (O_CLOEXEC on Unix,
// bInheritHandle=false on Windows) so child processes never inherit lock handles.
type FileLock struct {
	path     string
	mu       sync.Mutex
	released bool
	os       osLock
}

// Acquire acquires an exclusive lock on path, polling until acquired or ctx is
// cancelled. Parent directories are created automatically if needed.
func Acquire(ctx context.Context, path string) (*FileLock, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	delay := initialPollDelay
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lock, ok, err := TryAcquire(path)
		if err != nil {
			return nil, err
		}
		if ok {
			return lock, nil
		}

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return nil, ctx.Err()
		case <-timer.C:
		}
		if delay < maxPollDelay {
			delay *= 2
			if delay > maxPollDelay {
				delay = maxPollDelay
			}
		}
	}
}

// TryAcquire attempts to acquire an exclusive lock on path without blocking.
// When the lock is currently held by another holder, it returns (nil, false, nil).
func TryAcquire(path string) (*FileLock, bool, error) {
	if path == "" {
		return nil, false, errors.New("flock: empty lock path")
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, false, fmt.Errorf("flock: create parent dir for %s: %w", path, err)
		}
	}
	return tryAcquireOS(path)
}

// Path returns the filesystem path of the lock file.
func (l *FileLock) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// WriteHolderInfo writes diagnostic holder PID text starting at byte offset 0
// (strictly below LockOffset) so external readers can inspect who holds the
// lock without conflicting with the byte-range lock on Windows.
func (l *FileLock) WriteHolderInfo(pid int) error {
	if l == nil {
		return errors.New("flock: nil FileLock")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return errors.New("flock: lock already released")
	}
	data := []byte(fmt.Sprintf("%d\n", pid))
	if len(data) > maxHolderInfoBytes {
		data = data[:maxHolderInfoBytes]
	}
	return l.os.writeHolderInfo(data)
}

// Holder returns the process ID that the last holder of the lock on path has
// written, or 0.
func Holder(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer func() { _ = f.Close() }()
	var pid int
	_, _ = fmt.Fscanln(io.LimitReader(f, maxHolderInfoBytes), &pid)
	return pid
}

// Release unlocks and closes the underlying OS file descriptor/handle.
// Calling Release multiple times or on a nil receiver is safe and idempotent.
// The lock file itself is intentionally left on disk to avoid inode unlink races.
func (l *FileLock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return nil
	}
	l.released = true
	return l.os.release()
}
