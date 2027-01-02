//go:build darwin

package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ProdMask/dbbox/internal/sandbox"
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
// or when DBBOX_FORCE_COPY is set.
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
		// fsync hands each file to the drive. The last call, for the folder, also
		// empties the cache of the drive, which takes long for every single file.
		_, _, err := runFileWorkers(ctx, tree.files, defaultCopyWorkers(0), func(_ context.Context, entry treeFileEntry) (int64, error) {
			return 0, fsyncPath(filepath.Join(dstDir, entry.rel))
		})
		if err == nil {
			err = finalizeDstDirs(dstDir, tree, true)
		}
		if err != nil {
			_ = sandbox.RemoveAllWithRetry(dstDir)
			return CloneStats{}, fmt.Errorf("flush clone %q: %w", dstDir, err)
		}
	}

	return CloneStats{
		Backend:      BackendAPFSClonefile,
		Files:        len(tree.files),
		Bytes:        tree.totalBytes,
		FallbackUsed: false,
		Duration:     time.Since(start),
	}, nil
}

func fsyncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return unix.Fsync(int(f.Fd()))
}

func verifyPlatformConstants() error {
	return nil
}
