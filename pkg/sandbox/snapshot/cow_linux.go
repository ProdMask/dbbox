//go:build linux

package snapshot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

// Linux statfs filesystem magic numbers supporting FICLONE reflinks.
const (
	fsMagicBtrfs uint32 = 0x9123683E
	fsMagicXFS   uint32 = 0x58465342
	fsMagicZFS   uint32 = 0x2FC12FC1

	copyFileRangeMaxChunk = 256 << 20 // 256 MiB per copy_file_range syscall
)

// BackendName probes the filesystem hosting dir via unix.Statfs and returns
// "linux-ficlone" for Btrfs, XFS, and OpenZFS, or "parallel-copy" otherwise
// (or when forced via environment variable).
func BackendName(dir string) string {
	if forceCopyEnabled() {
		return BackendParallelCopy
	}
	if dir == "" {
		return BackendParallelCopy
	}
	probeDir := nearestExistingDir(dir)
	var st unix.Statfs_t
	if err := unix.Statfs(probeDir, &st); err != nil {
		return BackendParallelCopy
	}
	switch uint32(st.Type) {
	case fsMagicBtrfs, fsMagicXFS, fsMagicZFS:
		return BackendLinuxFIClone
	default:
		return BackendParallelCopy
	}
}

// CloneDir clones srcDir into dstDir by cloning each regular file with
// unix.IoctlFileClone (FICLONE), falling back per-file on EOPNOTSUPP, EXDEV,
// or EINVAL to unix.CopyFileRange and then io.Copy-equivalent pread/pwrite.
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
	syncFiles := syncRequested(ctx)

	tree, err := scanSourceTree(ctx, srcDir)
	if err != nil {
		return CloneStats{}, err
	}

	cleanupDst, err := prepareDstSkeleton(dstDir, tree)
	if err != nil {
		return CloneStats{}, err
	}
	defer func() {
		if cleanupDst {
			_ = sandbox.RemoveAllWithRetry(dstDir)
		}
	}()

	var (
		reflinkSucceeded atomic.Int64
		fallbackCount    atomic.Int64
		disableFIClone   atomic.Bool
		disableCopyRange atomic.Bool
	)

	copiedFiles, copiedBytes, err := runFileWorkers(ctx, tree.files, defaultCopyWorkers(0), func(wctx context.Context, entry treeFileEntry) (int64, error) {
		srcPath := filepath.Join(srcDir, entry.rel)
		dstPath := filepath.Join(dstDir, entry.rel)
		n, reflinked, usedFallback, err := cloneLinuxFile(
			wctx,
			srcPath,
			dstPath,
			entry.size,
			entry.mode,
			syncFiles,
			&disableFIClone,
			&disableCopyRange,
		)
		if err != nil {
			return 0, err
		}
		if reflinked {
			reflinkSucceeded.Add(1)
		}
		if usedFallback {
			fallbackCount.Add(1)
		}
		return n, nil
	})
	if err != nil {
		return CloneStats{}, err
	}

	if err := finalizeDstDirs(dstDir, tree, syncFiles); err != nil {
		return CloneStats{}, err
	}

	cleanupDst = false

	backend := BackendParallelCopy
	usedFallback := fallbackCount.Load() > 0
	if reflinkSucceeded.Load() > 0 {
		backend = BackendLinuxFIClone
	} else if !usedFallback {
		// Directory had no non-empty files; report the probed filesystem backend.
		backend = BackendName(dstDir)
		if backend == BackendParallelCopy {
			usedFallback = true
		}
	}

	return CloneStats{
		Backend:      backend,
		Files:        copiedFiles,
		Bytes:        copiedBytes,
		FallbackUsed: usedFallback,
		Duration:     time.Since(start),
	}, nil
}

func cloneLinuxFile(
	ctx context.Context,
	srcPath, dstPath string,
	size int64,
	mode os.FileMode,
	syncFile bool,
	disableFIClone *atomic.Bool,
	disableCopyRange *atomic.Bool,
) (copied int64, reflinked bool, usedFallback bool, err error) {
	srcFd, err := openRetryEINTR(srcPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, false, false, fmt.Errorf("open source file %q: %w", srcPath, err)
	}
	defer func() { _ = unix.Close(srcFd) }()

	createMode := uint32(mode | 0o600)
	if createMode == 0 {
		createMode = 0o600
	}
	dstFd, err := openRetryEINTR(dstPath, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, createMode)
	if err != nil {
		return 0, false, false, fmt.Errorf("create destination file %q: %w", dstPath, err)
	}

	closeAndRemove := func() {
		_ = unix.Close(dstFd)
		_ = os.Remove(dstPath)
	}

	if size > 0 {
		tryClone := !disableFIClone.Load()
		if tryClone {
			cloneErr := unix.IoctlFileClone(dstFd, srcFd)
			if cloneErr == nil {
				reflinked = true
				copied = size
			} else if isFICloneFallbackErr(cloneErr) {
				if shouldDisableFIClone(cloneErr) {
					disableFIClone.Store(true)
				}
				usedFallback = true
			} else {
				closeAndRemove()
				return 0, false, false, fmt.Errorf("ficlone %q -> %q: %w", srcPath, dstPath, cloneErr)
			}
		} else {
			usedFallback = true
		}

		if usedFallback {
			n, copyErr := copyLinuxFileData(ctx, srcFd, dstFd, size, disableCopyRange)
			if copyErr != nil {
				closeAndRemove()
				return 0, false, true, fmt.Errorf("fallback copy %q -> %q: %w", srcPath, dstPath, copyErr)
			}
			copied = n
		}
	}

	if mode != 0 && uint32(mode) != createMode {
		if err := unix.Fchmod(dstFd, uint32(mode)); err != nil {
			closeAndRemove()
			return 0, false, usedFallback, fmt.Errorf("fchmod %q: %w", dstPath, err)
		}
	}
	if syncFile {
		if err := unix.Fsync(dstFd); err != nil {
			closeAndRemove()
			return 0, false, usedFallback, fmt.Errorf("fsync %q: %w", dstPath, err)
		}
	}
	if err := unix.Close(dstFd); err != nil {
		_ = os.Remove(dstPath)
		return 0, false, usedFallback, fmt.Errorf("close %q: %w", dstPath, err)
	}
	return copied, reflinked, usedFallback, nil
}

func isFICloneFallbackErr(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EXDEV) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.ENOTTY) ||
		errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.EACCES)
}

func shouldDisableFIClone(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EXDEV) ||
		errors.Is(err, unix.ENOTTY) ||
		errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.EACCES)
}

func isCopyFileRangeFallbackErr(err error) bool {
	return errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EXDEV) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.EACCES)
}

func copyLinuxFileData(ctx context.Context, srcFd, dstFd int, size int64, disableCopyRange *atomic.Bool) (int64, error) {
	var srcOff, dstOff int64

	if !disableCopyRange.Load() {
		for srcOff < size {
			if err := ctx.Err(); err != nil {
				return srcOff, err
			}
			rem := size - srcOff
			chunk := copyFileRangeMaxChunk
			if rem < int64(chunk) {
				chunk = int(rem)
			}
			n, err := unix.CopyFileRange(srcFd, &srcOff, dstFd, &dstOff, chunk, 0)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				if isCopyFileRangeFallbackErr(err) {
					if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP) {
						disableCopyRange.Store(true)
					}
					break
				}
				return srcOff, err
			}
			if n == 0 {
				break
			}
		}
	}

	if srcOff >= size {
		return srcOff, nil
	}

	// Finish remaining bytes via io.Copy-equivalent buffered pread/pwrite loop.
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	buf := *bufPtr

	for {
		if err := ctx.Err(); err != nil {
			return srcOff, err
		}
		nr, rerr := preadRetryEINTR(srcFd, buf, srcOff)
		if nr > 0 {
			written := 0
			for written < nr {
				nw, werr := pwriteRetryEINTR(dstFd, buf[written:nr], dstOff)
				if werr != nil {
					return srcOff, werr
				}
				if nw == 0 {
					return srcOff, io.ErrShortWrite
				}
				written += nw
				dstOff += int64(nw)
			}
			srcOff += int64(nr)
		}
		if rerr != nil {
			return srcOff, rerr
		}
		if nr == 0 {
			return srcOff, nil
		}
	}
}

func openRetryEINTR(path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Open(path, flags, mode)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return fd, err
	}
}

func preadRetryEINTR(fd int, buf []byte, off int64) (int, error) {
	for {
		n, err := unix.Pread(fd, buf, off)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return n, err
	}
}

func pwriteRetryEINTR(fd int, buf []byte, off int64) (int, error) {
	for {
		n, err := unix.Pwrite(fd, buf, off)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return n, err
	}
}

// probeExclusiveOpen checks that path (typically ibdata1) is not locked by an
// active InnoDB process after shutdown. Missing files return nil.
func probeExclusiveOpen(ctx context.Context, path string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	fd, err := openRetryEINTR(path, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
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
