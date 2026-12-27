//go:build darwin

package snapshot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

// BackendName reports the snapshot CoW backend available for dir on macOS.
// It returns "parallel-copy" when forced via environment variable or when the
// underlying filesystem is explicitly non-APFS; otherwise "apfs-clonefile".
func BackendName(dir string) string {
	if forceCopyEnabled() {
		return BackendParallelCopy
	}
	if dir != "" {
		probeDir := nearestExistingDir(dir)
		var st unix.Statfs_t
		if err := unix.Statfs(probeDir, &st); err == nil {
			fsType := strings.ToLower(unix.ByteSliceToString(st.Fstypename[:]))
			if fsType != "" && fsType != "apfs" {
				return BackendParallelCopy
			}
		}
	}
	return BackendAPFSClonefile
}

// CloneDir clones srcDir to dstDir using directory-level APFS unix.Clonefile,
// transparently falling back to ParallelCopyDir on ENOTSUP, EXDEV, EOPNOTSUPP,
// or when DBBOX_FORCE_COPY / PRODMASK_SANDBOX_FORCE_COPY is set.
func CloneDir(ctx context.Context, srcDir, dstDir string) (CloneStats, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return CloneStats{}, err
	}

	if forceCopyEnabled() {
		stats, err := ParallelCopyDir(ctx, srcDir, dstDir, 0)
		if err != nil {
			return CloneStats{}, err
		}
		stats.FallbackUsed = true
		return stats, nil
	}

	start := time.Now()
	tree, err := scanSourceTree(ctx, srcDir)
	if err != nil {
		return CloneStats{}, err
	}

	if fi, lerr := os.Lstat(dstDir); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return CloneStats{}, fmt.Errorf("refusing symlink destination directory %q", dstDir)
		}
		return CloneStats{}, fmt.Errorf("destination directory %q already exists: %w", dstDir, os.ErrExist)
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return CloneStats{}, fmt.Errorf("lstat destination directory %q: %w", dstDir, lerr)
	}

	if parent := filepath.Dir(dstDir); parent != "" && parent != "." {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return CloneStats{}, fmt.Errorf("create destination parent %q: %w", parent, err)
		}
	}

	if err := unix.Clonefile(srcDir, dstDir, 0); err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EXDEV) || errors.Is(err, unix.EOPNOTSUPP) {
			stats, fbErr := ParallelCopyDir(ctx, srcDir, dstDir, 0)
			if fbErr != nil {
				return CloneStats{}, fbErr
			}
			stats.FallbackUsed = true
			return stats, nil
		}
		return CloneStats{}, fmt.Errorf("apfs clonefile %q -> %q: %w", srcDir, dstDir, err)
	}

	if syncRequested(ctx) {
		syncDirBestEffort(dstDir)
	}

	return CloneStats{
		Backend:      BackendAPFSClonefile,
		Files:        len(tree.files),
		Bytes:        tree.totalBytes,
		FallbackUsed: false,
		Duration:     time.Since(start),
	}, nil
}

// probeExclusiveOpen checks that path (typically ibdata1) is not locked by an
// active InnoDB process after shutdown. Missing files return nil.
func probeExclusiveOpen(ctx context.Context, path string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	var (
		fd  int
		err error
	)
	for {
		fd, err = unix.Open(path, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("probe exclusive access to %q", path), err)
	}
	defer func() { _ = unix.Close(fd) }()

	lk := unix.Flock_t{
		Type:   unix.F_WRLCK,
		Whence: io.SeekStart,
		Start:  0,
		Len:    0,
	}
	for {
		err = unix.FcntlFlock(uintptr(fd), unix.F_SETLK, &lk)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EACCES) {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("file %q is still locked after shutdown", path), err)
		}
	}
	return nil
}

func verifyPlatformConstants() error {
	return nil
}
