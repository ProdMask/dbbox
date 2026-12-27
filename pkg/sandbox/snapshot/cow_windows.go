//go:build windows

package snapshot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

// Explicit Win32 ReFS block-cloning and integrity-stream IOCTL constants.
const (
	fsctlDuplicateExtentsToFile  uint32 = 0x00098344
	fsctlSetSparse               uint32 = 0x000900C4
	fsctlGetIntegrityInfo        uint32 = 0x0009027C
	fsctlSetIntegrityInfo        uint32 = 0x0009C280
	fileSupportsBlockRefcounting uint32 = 0x08000000

	// Maximum extent length per FSCTL_DUPLICATE_EXTENTS_TO_FILE call (<= 2 GiB,
	// rounded down to a multiple of the volume cluster size).
	maxDuplicateExtentBytes int64 = 2 << 30
)

// duplicateExtentsData matches Win32 DUPLICATE_EXTENTS_DATA (winioctl.h).
// FileHandle is stored as uint64 (zero-extended HANDLE on little-endian
// Windows) so SourceFileOffset starts at byte offset 8 and the struct size is
// 32 bytes on both 386 and amd64/arm64 matching MSVC LARGE_INTEGER alignment.
type duplicateExtentsData struct {
	FileHandle       uint64
	SourceFileOffset int64
	TargetFileOffset int64
	ByteCount        int64
}

// fileSetSparseBuffer matches Win32 FILE_SET_SPARSE_BUFFER (winioctl.h).
type fileSetSparseBuffer struct {
	SetSparse byte
}

// getIntegrityInfoBuffer matches Win32 FSCTL_GET_INTEGRITY_INFORMATION_BUFFER.
type getIntegrityInfoBuffer struct {
	ChecksumAlgorithm        uint16
	Reserved                 uint16
	Flags                    uint32
	ChecksumChunkSizeInBytes uint32
	ClusterSizeInBytes       uint32
}

// setIntegrityInfoBuffer matches Win32 FSCTL_SET_INTEGRITY_INFORMATION_BUFFER.
type setIntegrityInfoBuffer struct {
	ChecksumAlgorithm uint16
	Reserved          uint16
	Flags             uint32
}

var (
	modKernel32          = windows.NewLazySystemDLL("kernel32.dll")
	procGetDiskFreeSpace = modKernel32.NewProc("GetDiskFreeSpaceW")
	procSetFilePointerEx = modKernel32.NewProc("SetFilePointerEx")
)

type windowsVolumeInfo struct {
	fsName             string
	fsFlags            uint32
	volumeSerialNumber uint32
	clusterSize        int64
	supportsReFSClone  bool
}

var errReFSFallback = errors.New("windows refs block clone unsupported; fallback to parallel copy")

// BackendName probes the volume hosting dir via GetVolumeInformationByHandleW
// and GetDiskFreeSpaceW, returning "windows-refs" on ReFS volumes that support
// block refcounting, or "parallel-copy" on NTFS or when forced via env var.
func BackendName(dir string) string {
	if forceCopyEnabled() {
		return BackendParallelCopy
	}
	if dir == "" {
		return BackendParallelCopy
	}
	info, err := probeWindowsVolume(nearestExistingDir(dir))
	if err != nil || !info.supportsReFSClone {
		return BackendParallelCopy
	}
	return BackendWindowsReFS
}

// CloneDir clones srcDir into dstDir using ReFS FSCTL_DUPLICATE_EXTENTS_TO_FILE
// when both directories reside on the same ReFS volume, transparently falling
// back to ParallelCopyDir on NTFS, cross-volume clones, unsupported IOCTL
// responses, or when forced via DBBOX_FORCE_COPY / PRODMASK_SANDBOX_FORCE_COPY.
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

	srcVol, srcErr := probeWindowsVolume(nearestExistingDir(srcDir))
	dstVol, dstErr := probeWindowsVolume(nearestExistingDir(filepath.Dir(dstDir)))
	if srcErr != nil || dstErr != nil ||
		!srcVol.supportsReFSClone || !dstVol.supportsReFSClone ||
		srcVol.volumeSerialNumber != dstVol.volumeSerialNumber ||
		srcVol.clusterSize <= 0 {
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
		refsClonedCount atomic.Int64
		tailCopyCount   atomic.Int64
	)

	copiedFiles, copiedBytes, err := runFileWorkers(ctx, tree.files, defaultCopyWorkers(0), func(wctx context.Context, entry treeFileEntry) (int64, error) {
		srcPath := filepath.Join(srcDir, entry.rel)
		dstPath := filepath.Join(dstDir, entry.rel)
		n, usedIOCTL, err := cloneReFSFile(wctx, srcPath, dstPath, srcVol.clusterSize, syncFiles)
		if err != nil {
			return 0, err
		}
		if usedIOCTL {
			refsClonedCount.Add(1)
		} else if n > 0 {
			tailCopyCount.Add(1)
		}
		return n, nil
	})
	if err != nil {
		if errors.Is(err, errReFSFallback) {
			cleanupDst = false
			_ = sandbox.RemoveAllWithRetry(dstDir)
			stats, fbErr := ParallelCopyDir(ctx, srcDir, dstDir, 0)
			if fbErr != nil {
				return CloneStats{}, fbErr
			}
			stats.FallbackUsed = true
			return stats, nil
		}
		return CloneStats{}, err
	}

	cleanupDst = false
	_ = refsClonedCount.Load()
	_ = tailCopyCount.Load()

	return CloneStats{
		Backend:      BackendWindowsReFS,
		Files:        copiedFiles,
		Bytes:        copiedBytes,
		FallbackUsed: false,
		Duration:     time.Since(start),
	}, nil
}

// cloneReFSFile executes the 6-step ReFS block-cloning protocol for a single file:
//  1. Short-circuit 0-byte files (create empty file and skip IOCTL).
//  2. Propagate FILE_ATTRIBUTE_SPARSE_FILE via FSCTL_SET_SPARSE and propagate
//     integrity streams via FSCTL_GET_INTEGRITY_INFORMATION -> FSCTL_SET_INTEGRITY_INFORMATION.
//  3. Compute alignedPrefix = (size / clusterSize) * clusterSize; if 0
//     (size < clusterSize), skip IOCTL and use normal io.Copy.
//  4. Pre-size target via SetFilePointerEx + SetEndOfFile without writing tail bytes.
//  5. Issue FSCTL_DUPLICATE_EXTENTS_TO_FILE for [0, alignedPrefix) in cluster-aligned
//     chunks <= 2 GiB BEFORE writing tail bytes.
//  6. Copy remaining unaligned tail [alignedPrefix, size) via ReadAt/WriteAt.
func cloneReFSFile(ctx context.Context, srcPath, dstPath string, clusterSize int64, syncFile bool) (int64, bool, error) {
	var (
		copied    int64
		usedIOCTL bool
	)

	err := retryWinTransient(ctx, func() error {
		srcP16, err := windows.UTF16PtrFromString(srcPath)
		if err != nil {
			return fmt.Errorf("encode source path %q: %w", srcPath, err)
		}
		dstP16, err := windows.UTF16PtrFromString(dstPath)
		if err != nil {
			return fmt.Errorf("encode destination path %q: %w", dstPath, err)
		}

		const srcShare = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
		srcH, err := windows.CreateFile(
			srcP16,
			windows.GENERIC_READ,
			srcShare,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_SEQUENTIAL_SCAN,
			0,
		)
		if err != nil {
			return fmt.Errorf("open source file %q: %w", srcPath, err)
		}
		srcFile := os.NewFile(uintptr(srcH), srcPath)
		defer func() { _ = srcFile.Close() }()

		var srcInfo windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(srcH, &srcInfo); err != nil {
			return fmt.Errorf("stat source handle %q: %w", srcPath, err)
		}
		size := (int64(srcInfo.FileSizeHigh) << 32) | int64(srcInfo.FileSizeLow)

		dstH, err := windows.CreateFile(
			dstP16,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.CREATE_ALWAYS,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		if err != nil {
			return fmt.Errorf("create destination file %q: %w", dstPath, err)
		}
		dstFile := os.NewFile(uintptr(dstH), dstPath)
		dstClosed := false
		cleanupDstFile := func() {
			if !dstClosed {
				_ = dstFile.Close()
				dstClosed = true
			}
			_ = sandbox.RemoveWithRetry(dstPath)
		}

		// Step 1: 0-byte file -> empty file, skip IOCTL.
		if size == 0 {
			if syncFile {
				if err := windows.FlushFileBuffers(dstH); err != nil {
					cleanupDstFile()
					return fmt.Errorf("flush empty destination %q: %w", dstPath, err)
				}
			}
			dstClosed = true
			if err := dstFile.Close(); err != nil {
				_ = sandbox.RemoveWithRetry(dstPath)
				return fmt.Errorf("close empty destination %q: %w", dstPath, err)
			}
			copied = 0
			usedIOCTL = false
			return nil
		}

		// Step 2: Propagate sparse attribute and integrity stream metadata.
		effectiveCluster := clusterSize
		if srcInfo.FileAttributes&windows.FILE_ATTRIBUTE_SPARSE_FILE != 0 {
			sparseBuf := fileSetSparseBuffer{SetSparse: 1}
			var bytesRet uint32
			if err := windows.DeviceIoControl(
				dstH,
				fsctlSetSparse,
				(*byte)(unsafe.Pointer(&sparseBuf)),
				uint32(unsafe.Sizeof(sparseBuf)),
				nil,
				0,
				&bytesRet,
				nil,
			); err != nil {
				if isWindowsCoWUnsupported(err) {
					cleanupDstFile()
					return fmt.Errorf("%w: set sparse on %q: %v", errReFSFallback, dstPath, err)
				}
				cleanupDstFile()
				return fmt.Errorf("set sparse attribute on %q: %w", dstPath, err)
			}
		}

		var getInteg getIntegrityInfoBuffer
		var integRet uint32
		if err := windows.DeviceIoControl(
			srcH,
			fsctlGetIntegrityInfo,
			nil,
			0,
			(*byte)(unsafe.Pointer(&getInteg)),
			uint32(unsafe.Sizeof(getInteg)),
			&integRet,
			nil,
		); err == nil {
			if int64(getInteg.ClusterSizeInBytes) > effectiveCluster {
				effectiveCluster = int64(getInteg.ClusterSizeInBytes)
			}
			setInteg := setIntegrityInfoBuffer{
				ChecksumAlgorithm: getInteg.ChecksumAlgorithm,
				Reserved:          0,
				Flags:             getInteg.Flags,
			}
			var setRet uint32
			if setErr := windows.DeviceIoControl(
				dstH,
				fsctlSetIntegrityInfo,
				(*byte)(unsafe.Pointer(&setInteg)),
				uint32(unsafe.Sizeof(setInteg)),
				nil,
				0,
				&setRet,
				nil,
			); setErr != nil {
				if isWindowsCoWUnsupported(setErr) {
					cleanupDstFile()
					return fmt.Errorf("%w: set integrity info on %q: %v", errReFSFallback, dstPath, setErr)
				}
				cleanupDstFile()
				return fmt.Errorf("set integrity info on %q: %w", dstPath, setErr)
			}
		} else if !isWindowsCoWUnsupported(err) {
			cleanupDstFile()
			return fmt.Errorf("get integrity info on %q: %w", srcPath, err)
		}

		// Step 3: Compute alignedPrefix; if file is smaller than 1 cluster,
		// skip IOCTL and use normal io.Copy.
		alignedPrefix := computeAlignedPrefix(size, effectiveCluster)
		if alignedPrefix == 0 {
			bufPtr := copyBufPool.Get().(*[]byte)
			n, copyErr := copyWithContext(ctx, dstFile, srcFile, *bufPtr)
			copyBufPool.Put(bufPtr)
			if copyErr != nil {
				cleanupDstFile()
				return fmt.Errorf("copy small ReFS file %q -> %q: %w", srcPath, dstPath, copyErr)
			}
			if syncFile {
				if err := windows.FlushFileBuffers(dstH); err != nil {
					cleanupDstFile()
					return fmt.Errorf("flush %q: %w", dstPath, err)
				}
			}
			dstClosed = true
			if err := dstFile.Close(); err != nil {
				_ = sandbox.RemoveWithRetry(dstPath)
				return fmt.Errorf("close %q: %w", dstPath, err)
			}
			copied = n
			usedIOCTL = false
			return nil
		}

		// Step 4: Set target file length to size WITHOUT writing tail bytes yet.
		if _, err := setFilePointerEx(dstH, size, windows.FILE_BEGIN); err != nil {
			cleanupDstFile()
			return fmt.Errorf("SetFilePointerEx(%q, %d): %w", dstPath, size, err)
		}
		if err := windows.SetEndOfFile(dstH); err != nil {
			cleanupDstFile()
			return fmt.Errorf("SetEndOfFile(%q, %d): %w", dstPath, size, err)
		}

		// Step 5: Duplicate extents [0, alignedPrefix) in cluster-aligned chunks
		// <= 2 GiB BEFORE writing tail bytes (avoiding synchronous prefix zero-fill).
		maxChunk := computeMaxDuplicateChunk(effectiveCluster)
		for offset := int64(0); offset < alignedPrefix; {
			if err := ctx.Err(); err != nil {
				cleanupDstFile()
				return err
			}
			chunk := alignedPrefix - offset
			if chunk > maxChunk {
				chunk = maxChunk
			}
			req := duplicateExtentsData{
				FileHandle:       uint64(srcH),
				SourceFileOffset: offset,
				TargetFileOffset: offset,
				ByteCount:        chunk,
			}
			var bytesRet uint32
			if err := windows.DeviceIoControl(
				dstH,
				fsctlDuplicateExtentsToFile,
				(*byte)(unsafe.Pointer(&req)),
				uint32(unsafe.Sizeof(req)),
				nil,
				0,
				&bytesRet,
				nil,
			); err != nil {
				if isWindowsCoWUnsupported(err) {
					cleanupDstFile()
					return fmt.Errorf("%w: duplicate extents %q -> %q: %v", errReFSFallback, srcPath, dstPath, err)
				}
				cleanupDstFile()
				return fmt.Errorf("duplicate extents %q -> %q (offset=%d len=%d): %w", srcPath, dstPath, offset, chunk, err)
			}
			offset += chunk
		}

		// Step 6: Copy remaining unaligned tail [alignedPrefix, size) via ReadAt/WriteAt.
		if alignedPrefix < size {
			bufPtr := copyBufPool.Get().(*[]byte)
			buf := *bufPtr
			off := alignedPrefix
			for off < size {
				if err := ctx.Err(); err != nil {
					copyBufPool.Put(bufPtr)
					cleanupDstFile()
					return err
				}
				toRead := int64(len(buf))
				if rem := size - off; rem < toRead {
					toRead = rem
				}
				nr, rerr := srcFile.ReadAt(buf[:toRead], off)
				if nr > 0 {
					nw, werr := dstFile.WriteAt(buf[:nr], off)
					if werr != nil {
						copyBufPool.Put(bufPtr)
						cleanupDstFile()
						return fmt.Errorf("write tail %q at offset %d: %w", dstPath, off, werr)
					}
					if nw != nr {
						copyBufPool.Put(bufPtr)
						cleanupDstFile()
						return fmt.Errorf("short tail write on %q at offset %d: %w", dstPath, off, io.ErrShortWrite)
					}
					off += int64(nr)
				}
				if rerr != nil {
					if errors.Is(rerr, io.EOF) && off >= size {
						break
					}
					copyBufPool.Put(bufPtr)
					cleanupDstFile()
					return fmt.Errorf("read tail %q at offset %d: %w", srcPath, off, rerr)
				}
				if nr == 0 {
					copyBufPool.Put(bufPtr)
					cleanupDstFile()
					return fmt.Errorf("unexpected zero-byte tail read on %q at offset %d", srcPath, off)
				}
			}
			copyBufPool.Put(bufPtr)
		}

		if syncFile {
			if err := windows.FlushFileBuffers(dstH); err != nil {
				cleanupDstFile()
				return fmt.Errorf("flush cloned ReFS file %q: %w", dstPath, err)
			}
		}

		dstClosed = true
		if err := dstFile.Close(); err != nil {
			_ = sandbox.RemoveWithRetry(dstPath)
			return fmt.Errorf("close cloned ReFS file %q: %w", dstPath, err)
		}

		copied = size
		usedIOCTL = true
		return nil
	})
	return copied, usedIOCTL, err
}

func computeAlignedPrefix(size, clusterSize int64) int64 {
	if size <= 0 || clusterSize <= 0 {
		return 0
	}
	return (size / clusterSize) * clusterSize
}

func computeMaxDuplicateChunk(clusterSize int64) int64 {
	if clusterSize <= 0 {
		return maxDuplicateExtentBytes
	}
	chunk := (maxDuplicateExtentBytes / clusterSize) * clusterSize
	if chunk <= 0 {
		return clusterSize
	}
	return chunk
}

func isWindowsCoWUnsupported(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_SUPPORTED) ||
		errors.Is(err, windows.ERROR_INVALID_FUNCTION) ||
		errors.Is(err, windows.ERROR_NOT_SAME_DEVICE) ||
		errors.Is(err, windows.ERROR_INVALID_PARAMETER)
}

func probeWindowsVolume(dir string) (windowsVolumeInfo, error) {
	dirP16, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return windowsVolumeInfo{}, err
	}

	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	h, err := windows.CreateFile(
		dirP16,
		0,
		shareAll,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return windowsVolumeInfo{}, fmt.Errorf("open directory handle %q: %w", dir, err)
	}
	defer func() { _ = windows.CloseHandle(h) }()

	var (
		serial   uint32
		fsFlags  uint32
		fsName16 [64]uint16
	)
	if err := windows.GetVolumeInformationByHandle(
		h,
		nil,
		0,
		&serial,
		nil,
		&fsFlags,
		&fsName16[0],
		uint32(len(fsName16)),
	); err != nil {
		return windowsVolumeInfo{}, fmt.Errorf("GetVolumeInformationByHandle(%q): %w", dir, err)
	}
	fsName := windows.UTF16ToString(fsName16[:])

	var root16 [windows.MAX_LONG_PATH]uint16
	if err := windows.GetVolumePathName(dirP16, &root16[0], uint32(len(root16))); err != nil {
		return windowsVolumeInfo{}, fmt.Errorf("GetVolumePathName(%q): %w", dir, err)
	}

	sectorsPerCluster, bytesPerSector, err := getDiskFreeSpace(&root16[0])
	if err != nil {
		return windowsVolumeInfo{}, fmt.Errorf("GetDiskFreeSpaceW(%q): %w", dir, err)
	}

	clusterSize := int64(sectorsPerCluster) * int64(bytesPerSector)
	isReFS := strings.EqualFold(fsName, "ReFS") && (fsFlags&fileSupportsBlockRefcounting != 0) && clusterSize > 0
	return windowsVolumeInfo{
		fsName:             fsName,
		fsFlags:            fsFlags,
		volumeSerialNumber: serial,
		clusterSize:        clusterSize,
		supportsReFSClone:  isReFS,
	}, nil
}

func getDiskFreeSpace(rootPath *uint16) (sectorsPerCluster, bytesPerSector uint32, err error) {
	var freeClusters, totalClusters uint32
	r1, _, e1 := procGetDiskFreeSpace.Call(
		uintptr(unsafe.Pointer(rootPath)),
		uintptr(unsafe.Pointer(&sectorsPerCluster)),
		uintptr(unsafe.Pointer(&bytesPerSector)),
		uintptr(unsafe.Pointer(&freeClusters)),
		uintptr(unsafe.Pointer(&totalClusters)),
	)
	if r1 == 0 {
		if errno, ok := e1.(syscall.Errno); ok && errno != 0 {
			return 0, 0, errno
		}
		return 0, 0, syscall.EINVAL
	}
	return sectorsPerCluster, bytesPerSector, nil
}

func setFilePointerEx(h windows.Handle, distance int64, moveMethod uint32) (int64, error) {
	var (
		newPos int64
		r1     uintptr
		e1     error
	)
	if unsafe.Sizeof(uintptr(0)) == 8 {
		r1, _, e1 = procSetFilePointerEx.Call(
			uintptr(h),
			uintptr(distance),
			uintptr(unsafe.Pointer(&newPos)),
			uintptr(moveMethod),
		)
	} else {
		r1, _, e1 = procSetFilePointerEx.Call(
			uintptr(h),
			uintptr(uint32(distance)),
			uintptr(uint32(uint64(distance)>>32)),
			uintptr(unsafe.Pointer(&newPos)),
			uintptr(moveMethod),
		)
	}
	if r1 == 0 {
		if errno, ok := e1.(syscall.Errno); ok && errno != 0 {
			return 0, errno
		}
		return 0, syscall.EINVAL
	}
	return newPos, nil
}

// probeExclusiveOpen opens path (typically ibdata1) with exclusive share mode
// (shareMode=0) and bounded exponential backoff to verify InnoDB and Windows
// Defender have released all file handles before cloning or swapping data/.
func probeExclusiveOpen(ctx context.Context, path string) error {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("invalid path %q", path), err)
	}
	err = retryWinTransient(ctx, func() error {
		h, openErr := windows.CreateFile(
			p16,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0, // Exclusive share mode: fails if any other process holds a handle.
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		if openErr != nil {
			if errors.Is(openErr, windows.ERROR_FILE_NOT_FOUND) || errors.Is(openErr, windows.ERROR_PATH_NOT_FOUND) {
				return nil
			}
			return openErr
		}
		_ = windows.CloseHandle(h)
		return nil
	})
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("exclusive probe failed for %q (file still in use)", path), err)
	}
	return nil
}

func verifyPlatformConstants() error {
	if got := unsafe.Sizeof(duplicateExtentsData{}); got != 32 {
		return fmt.Errorf("duplicateExtentsData size = %d, want 32", got)
	}
	if got := unsafe.Offsetof(duplicateExtentsData{}.SourceFileOffset); got != 8 {
		return fmt.Errorf("duplicateExtentsData.SourceFileOffset offset = %d, want 8", got)
	}
	if got := unsafe.Offsetof(duplicateExtentsData{}.TargetFileOffset); got != 16 {
		return fmt.Errorf("duplicateExtentsData.TargetFileOffset offset = %d, want 16", got)
	}
	if got := unsafe.Offsetof(duplicateExtentsData{}.ByteCount); got != 24 {
		return fmt.Errorf("duplicateExtentsData.ByteCount offset = %d, want 24", got)
	}
	if got := unsafe.Sizeof(getIntegrityInfoBuffer{}); got != 16 {
		return fmt.Errorf("getIntegrityInfoBuffer size = %d, want 16", got)
	}
	if got := unsafe.Sizeof(setIntegrityInfoBuffer{}); got != 8 {
		return fmt.Errorf("setIntegrityInfoBuffer size = %d, want 8", got)
	}
	if got := computeAlignedPrefix(65536*2+123, 65536); got != 65536*2 {
		return fmt.Errorf("computeAlignedPrefix mismatch: got %d", got)
	}
	if got := computeAlignedPrefix(4096, 65536); got != 0 {
		return fmt.Errorf("computeAlignedPrefix(<cluster) = %d, want 0", got)
	}
	if got := computeMaxDuplicateChunk(65536); got != maxDuplicateExtentBytes || got%65536 != 0 {
		return fmt.Errorf("computeMaxDuplicateChunk(65536) = %d", got)
	}
	return nil
}
