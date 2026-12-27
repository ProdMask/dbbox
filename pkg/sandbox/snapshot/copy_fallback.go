// Package snapshot implements cross-platform copy-on-write (CoW) directory
// cloning, manifest hashing/verification, and crash-safe snapshot save/restore
// using a persistent restore.intent.json journal.
package snapshot

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

// Supported CoW and copy backend names reported in CloneStats and SnapshotMeta.
const (
	BackendAPFSClonefile = "apfs-clonefile"
	BackendLinuxFIClone  = "linux-ficlone"
	BackendWindowsReFS   = "windows-refs"
	BackendParallelCopy  = "parallel-copy"
)

const (
	copyBufferSize       = 1 << 20 // 1 MiB pooled buffer for fallback file copies
	maxDefaultWorkers    = 8
	winRetryInitialDelay = 50 * time.Millisecond
	winRetryMaxElapsed   = 3 * time.Second
)

// Windows transient lock/sharing error numbers (checked strictly on Windows).
const (
	winErrAccessDenied     syscall.Errno = 5
	winErrSharingViolation syscall.Errno = 32
	winErrLockViolation    syscall.Errno = 33
)

var copyBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, copyBufferSize)
		return &buf
	},
}

type syncCtxKey struct{}

// WithSync returns a derived context requesting that cloned/copied destination
// files and directories be flushed to stable storage via fsync.
func WithSync(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, syncCtxKey{}, true)
}

func syncRequested(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(syncCtxKey{}).(bool)
	return v
}

// CloneStats reports the backend used, file and byte counts, fallback status,
// and wall-clock duration of a directory clone or copy operation.
type CloneStats struct {
	Backend      string        `json:"backend"`
	Files        int           `json:"files"`
	Bytes        int64         `json:"bytes"`
	FallbackUsed bool          `json:"fallback_used"`
	Duration     time.Duration `json:"duration"`
}

// CopyOptions configures ParallelCopyDirWithOptions.
type CopyOptions struct {
	Workers int
	Sync    bool
}

// OSSnapshotter adapts the package-level platform CoW functions to a
// struct-based Snapshotter interface.
type OSSnapshotter struct{}

// BackendName reports the active snapshot backend for dir.
func (OSSnapshotter) BackendName(dir string) string {
	return BackendName(dir)
}

// CloneDir clones srcDir into dstDir using the active platform backend.
func (OSSnapshotter) CloneDir(ctx context.Context, srcDir, dstDir string) (CloneStats, error) {
	return CloneDir(ctx, srcDir, dstDir)
}

// forceCopyEnabled reports whether DBBOX_FORCE_COPY or
// PRODMASK_SANDBOX_FORCE_COPY explicitly disables native CoW reflinks.
func forceCopyEnabled() bool {
	for _, key := range []string{"DBBOX_FORCE_COPY", "PRODMASK_SANDBOX_FORCE_COPY"} {
		v := strings.TrimSpace(os.Getenv(key))
		if v == "1" || strings.EqualFold(v, "true") {
			return true
		}
	}
	return false
}

func defaultCopyWorkers(requested int) int {
	if requested > 0 {
		return requested
	}
	n := runtime.NumCPU()
	if n > maxDefaultWorkers {
		n = maxDefaultWorkers
	}
	if n < 1 {
		n = 1
	}
	return n
}

type treeDirEntry struct {
	rel  string
	mode os.FileMode
}

type treeFileEntry struct {
	rel  string
	size int64
	mode os.FileMode
}

type sourceTree struct {
	rootMode   os.FileMode
	dirs       []treeDirEntry
	files      []treeFileEntry
	totalBytes int64
}

// scanSourceTree walks srcDir once, rejecting symlinks and non-regular files
// cleanly so all OS backends enforce identical safety invariants.
func scanSourceTree(ctx context.Context, srcDir string) (sourceTree, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return sourceTree{}, err
	}

	rootInfo, err := os.Lstat(srcDir)
	if err != nil {
		return sourceTree{}, fmt.Errorf("stat source directory %q: %w", srcDir, err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 {
		return sourceTree{}, fmt.Errorf("refusing symlink source directory %q", srcDir)
	}
	if !rootInfo.IsDir() {
		return sourceTree{}, fmt.Errorf("source path %q is not a directory", srcDir)
	}

	tree := sourceTree{
		rootMode: rootInfo.Mode().Perm(),
	}

	err = filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if path == srcDir {
			return nil
		}

		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return fmt.Errorf("compute relative path for %q: %w", path, err)
		}

		typ := d.Type()
		if typ&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink %q in snapshot source tree", rel)
		}
		if typ&os.ModeIrregular != 0 {
			return fmt.Errorf("refusing irregular/reparse entry %q (mode %s) in snapshot source tree", rel, typ)
		}
		if d.IsDir() {
			info, err := d.Info()
			if err != nil {
				return fmt.Errorf("stat directory %q: %w", rel, err)
			}
			tree.dirs = append(tree.dirs, treeDirEntry{
				rel:  rel,
				mode: info.Mode().Perm(),
			})
			return nil
		}
		if !typ.IsRegular() {
			return fmt.Errorf("refusing non-regular file %q (mode %s) in snapshot source tree", rel, typ)
		}

		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("stat file %q: %w", rel, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing non-regular file %q (mode %s) in snapshot source tree", rel, info.Mode())
		}
		tree.files = append(tree.files, treeFileEntry{
			rel:  rel,
			size: info.Size(),
			mode: info.Mode().Perm(),
		})
		tree.totalBytes += info.Size()
		return nil
	})
	if err != nil {
		return sourceTree{}, err
	}
	return tree, nil
}

// ParallelCopyDir recursively copies srcDir to dstDir using a bounded worker
// pool (default min(8, runtime.NumCPU())). It rejects symlinks and non-regular
// files, preserves file modes, retries transient Windows sharing violations,
// and fsyncs destination files when requested via WithSync(ctx).
func ParallelCopyDir(ctx context.Context, srcDir, dstDir string, workers int) (CloneStats, error) {
	return ParallelCopyDirWithOptions(ctx, srcDir, dstDir, CopyOptions{
		Workers: workers,
		Sync:    syncRequested(ctx),
	})
}

// ParallelCopyDirWithOptions performs a bounded-parallel copy with explicit
// worker count and fsync controls.
func ParallelCopyDirWithOptions(ctx context.Context, srcDir, dstDir string, opts CopyOptions) (CloneStats, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()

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

	copiedFiles, copiedBytes, err := runFileWorkers(ctx, tree.files, defaultCopyWorkers(opts.Workers), func(wctx context.Context, entry treeFileEntry) (int64, error) {
		srcPath := filepath.Join(srcDir, entry.rel)
		dstPath := filepath.Join(dstDir, entry.rel)
		return copyRegularFile(wctx, srcPath, dstPath, entry.mode, opts.Sync)
	})
	if err != nil {
		return CloneStats{}, err
	}

	if err := finalizeDstDirs(dstDir, tree, opts.Sync); err != nil {
		return CloneStats{}, err
	}

	cleanupDst = false
	return CloneStats{
		Backend:      BackendParallelCopy,
		Files:        copiedFiles,
		Bytes:        copiedBytes,
		FallbackUsed: false,
		Duration:     time.Since(start),
	}, nil
}

func prepareDstSkeleton(dstDir string, tree sourceTree) (created bool, err error) {
	if fi, lerr := os.Lstat(dstDir); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("refusing symlink destination directory %q", dstDir)
		}
		return false, fmt.Errorf("destination directory %q already exists: %w", dstDir, os.ErrExist)
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return false, fmt.Errorf("lstat destination directory %q: %w", dstDir, lerr)
	}

	if parent := filepath.Dir(dstDir); parent != "" && parent != "." {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return false, fmt.Errorf("create destination parent %q: %w", parent, err)
		}
	}

	rootCreateMode := tree.rootMode | 0o700
	if err := os.Mkdir(dstDir, rootCreateMode); err != nil {
		return false, fmt.Errorf("create destination directory %q: %w", dstDir, err)
	}

	for _, d := range tree.dirs {
		subDst := filepath.Join(dstDir, d.rel)
		if err := os.Mkdir(subDst, d.mode|0o700); err != nil {
			_ = sandbox.RemoveAllWithRetry(dstDir)
			return false, fmt.Errorf("create destination subdirectory %q: %w", d.rel, err)
		}
	}
	return true, nil
}

func finalizeDstDirs(dstDir string, tree sourceTree, syncDirs bool) error {
	if runtime.GOOS != "windows" {
		// Restore original modes deepest-first so read-only subdirs still let us
		// populate files before tightening permissions.
		for i := len(tree.dirs) - 1; i >= 0; i-- {
			d := tree.dirs[i]
			subDst := filepath.Join(dstDir, d.rel)
			if syncDirs {
				syncDirBestEffort(subDst)
			}
			if d.mode != (d.mode | 0o700) {
				if err := os.Chmod(subDst, d.mode); err != nil {
					return fmt.Errorf("restore directory mode on %q: %w", d.rel, err)
				}
			}
		}
		if syncDirs {
			syncDirBestEffort(dstDir)
		}
		if tree.rootMode != 0 && tree.rootMode != (tree.rootMode|0o700) {
			if err := os.Chmod(dstDir, tree.rootMode); err != nil {
				return fmt.Errorf("restore root directory mode on %q: %w", dstDir, err)
			}
		}
	}
	return nil
}

func runFileWorkers(
	ctx context.Context,
	files []treeFileEntry,
	workers int,
	fn func(context.Context, treeFileEntry) (int64, error),
) (int, int64, error) {
	if len(files) == 0 {
		return 0, 0, ctx.Err()
	}
	if workers > len(files) {
		workers = len(files)
	}
	if workers < 1 {
		workers = 1
	}

	wctx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan treeFileEntry, workers*2)
	var (
		wg         sync.WaitGroup
		errOnce    sync.Once
		firstErr   error
		totalFiles atomic.Int64
		totalBytes atomic.Int64
	)

	setErr := func(err error) {
		errOnce.Do(func() {
			firstErr = err
			cancel()
		})
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for entry := range jobs {
				if err := wctx.Err(); err != nil {
					setErr(err)
					return
				}
				n, err := fn(wctx, entry)
				if err != nil {
					setErr(err)
					return
				}
				totalFiles.Add(1)
				totalBytes.Add(n)
			}
		}()
	}

	for _, entry := range files {
		select {
		case <-wctx.Done():
			setErr(wctx.Err())
			close(jobs)
			wg.Wait()
			return 0, 0, firstErr
		case jobs <- entry:
		}
	}
	close(jobs)
	wg.Wait()

	if firstErr != nil {
		return 0, 0, firstErr
	}
	return int(totalFiles.Load()), totalBytes.Load(), nil
}

func copyRegularFile(ctx context.Context, srcPath, dstPath string, mode os.FileMode, syncFile bool) (int64, error) {
	var copied int64
	err := retryWinTransient(ctx, func() error {
		src, err := os.Open(srcPath)
		if err != nil {
			return fmt.Errorf("open source file %q: %w", srcPath, err)
		}
		defer func() { _ = src.Close() }()

		createMode := mode | 0o600
		if createMode == 0 {
			createMode = 0o600
		}
		dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, createMode)
		if err != nil {
			return fmt.Errorf("create destination file %q: %w", dstPath, err)
		}

		bufPtr := copyBufPool.Get().(*[]byte)
		n, copyErr := copyWithContext(ctx, dst, src, *bufPtr)
		copyBufPool.Put(bufPtr)
		if copyErr != nil {
			_ = dst.Close()
			_ = sandbox.RemoveWithRetry(dstPath)
			return fmt.Errorf("copy %q -> %q: %w", srcPath, dstPath, copyErr)
		}

		if syncFile {
			if err := dst.Sync(); err != nil {
				_ = dst.Close()
				_ = sandbox.RemoveWithRetry(dstPath)
				return fmt.Errorf("sync destination file %q: %w", dstPath, err)
			}
		}

		if err := dst.Close(); err != nil {
			_ = sandbox.RemoveWithRetry(dstPath)
			return fmt.Errorf("close destination file %q: %w", dstPath, err)
		}

		if runtime.GOOS != "windows" && mode != 0 && mode != createMode {
			if err := os.Chmod(dstPath, mode); err != nil {
				return fmt.Errorf("chmod destination file %q: %w", dstPath, err)
			}
		}

		copied = n
		return nil
	})
	return copied, err
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader, buf []byte) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			written := 0
			for written < nr {
				nw, werr := dst.Write(buf[written:nr])
				if nw > 0 {
					written += nw
					total += int64(nw)
				}
				if werr != nil {
					return total, werr
				}
				if nw == 0 {
					return total, io.ErrShortWrite
				}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}

func retryWinTransient(ctx context.Context, op func() error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	err := op()
	if err == nil || !isTransientWinShareErr(err) {
		return err
	}

	deadline := time.Now().Add(winRetryMaxElapsed)
	delay := winRetryInitialDelay
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return err
		}
		sleep := delay
		if sleep > remaining {
			sleep = remaining
		}
		timer := time.NewTimer(sleep)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return ctx.Err()
		case <-timer.C:
		}

		err = op()
		if err == nil || !isTransientWinShareErr(err) {
			return err
		}
		delay *= 2
	}
}

func isTransientWinShareErr(err error) bool {
	if runtime.GOOS != "windows" || err == nil {
		return false
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case winErrSharingViolation, winErrAccessDenied, winErrLockViolation:
		return true
	default:
		return false
	}
}

func syncDirBestEffort(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	if f, err := os.Open(dir); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func nearestExistingDir(path string) string {
	cur := filepath.Clean(path)
	for {
		if info, err := os.Stat(cur); err == nil {
			if info.IsDir() {
				return cur
			}
			return filepath.Dir(cur)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cur
		}
		cur = parent
	}
}
