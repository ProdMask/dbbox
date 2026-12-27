//go:build unix

package flock

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

type osLock struct {
	fd int
}

func tryAcquireOS(path string) (*FileLock, bool, error) {
	var fd int
	var err error
	for {
		fd, err = unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC, 0o600)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		return nil, false, fmt.Errorf("flock: open %s: %w", path, err)
	}

	for {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		break
	}
	if err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("flock: lock %s: %w", path, err)
	}

	return &FileLock{
		path: path,
		os:   osLock{fd: fd},
	}, true, nil
}

func (o *osLock) writeHolderInfo(data []byte) error {
	for {
		err := unix.Ftruncate(o.fd, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("flock: truncate holder info: %w", err)
		}
		break
	}
	off := 0
	for off < len(data) {
		n, err := unix.Pwrite(o.fd, data[off:], int64(off))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("flock: write holder info: %w", err)
		}
		off += n
	}
	return nil
}

func (o *osLock) release() error {
	if o.fd < 0 {
		return nil
	}
	fd := o.fd
	o.fd = -1

	var unlockErr error
	for {
		unlockErr = unix.Flock(fd, unix.LOCK_UN)
		if !errors.Is(unlockErr, unix.EINTR) {
			break
		}
	}
	closeErr := unix.Close(fd)
	if unlockErr != nil {
		return fmt.Errorf("flock: unlock: %w", unlockErr)
	}
	if closeErr != nil {
		return fmt.Errorf("flock: close: %w", closeErr)
	}
	return nil
}
