//go:build windows

package flock

import (
	"errors"
	"fmt"
	"io"
	"unsafe"

	"golang.org/x/sys/windows"
)

type osLock struct {
	handle windows.Handle
}

func tryAcquireOS(path string) (*FileLock, bool, error) {
	pathUTF16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, false, fmt.Errorf("flock: invalid path %s: %w", path, err)
	}

	// Explicitly disable handle inheritance (bInheritHandle = false) so child
	// processes such as mysqld/mariadbd never inherit lock handles.
	sa := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 0,
	}

	const shareMode = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	h, err := windows.CreateFile(
		pathUTF16,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		shareMode,
		&sa,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, false, fmt.Errorf("flock: open %s: %w", path, err)
	}

	ol := lockOverlapped()
	const flags = windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY
	if err := windows.LockFileEx(h, flags, 0, 1, 0, &ol); err != nil {
		_ = windows.CloseHandle(h)
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("flock: lock %s: %w", path, err)
	}

	return &FileLock{
		path: path,
		os:   osLock{handle: h},
	}, true, nil
}

func (o *osLock) writeHolderInfo(data []byte) error {
	if _, err := windows.Seek(o.handle, 0, io.SeekStart); err != nil {
		return fmt.Errorf("flock: seek holder info: %w", err)
	}
	off := 0
	for off < len(data) {
		var written uint32
		if err := windows.WriteFile(o.handle, data[off:], &written, nil); err != nil {
			return fmt.Errorf("flock: write holder info: %w", err)
		}
		off += int(written)
	}
	if err := windows.SetEndOfFile(o.handle); err != nil {
		return fmt.Errorf("flock: truncate holder info: %w", err)
	}
	return nil
}

func (o *osLock) release() error {
	if o.handle == 0 || o.handle == windows.InvalidHandle {
		return nil
	}
	h := o.handle
	o.handle = windows.InvalidHandle

	ol := lockOverlapped()
	unlockErr := windows.UnlockFileEx(h, 0, 1, 0, &ol)
	closeErr := windows.CloseHandle(h)
	if unlockErr != nil {
		return fmt.Errorf("flock: unlock: %w", unlockErr)
	}
	if closeErr != nil {
		return fmt.Errorf("flock: close: %w", closeErr)
	}
	return nil
}

func lockOverlapped() windows.Overlapped {
	return windows.Overlapped{
		Offset:     uint32(LockOffset),
		OffsetHigh: uint32(uint64(LockOffset) >> 32),
	}
}
