//go:build windows

package procinfo

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

const (
	winStillActive            = 259 // STILL_ACTIVE
	winAFInet                 = 2   // AF_INET
	winTCPTableOwnerPIDListen = 3   // TCP_TABLE_OWNER_PID_LISTENER
	winMIBTCPStateListen      = 2   // MIB_TCP_STATE_LISTEN
	winMIBTCPRowOwnerPIDSize  = 24  // 6 * sizeof(uint32)
)

var (
	modIPHlpAPI                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable    = modIPHlpAPI.NewProc("GetExtendedTcpTable")
	modKernel32                = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryStatusEx   = modKernel32.NewProc("GlobalMemoryStatusEx")
	procGetProcessAffinityMask = modKernel32.NewProc("GetProcessAffinityMask")
	procIsProcessInJob         = modKernel32.NewProc("IsProcessInJob")
)

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func inspectOS(pid int) (Info, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return Info{PID: pid, Alive: false}, nil
		}
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return Info{PID: pid, Alive: true}, fmt.Errorf("procinfo: access denied opening PID %d: %w", pid, err)
		}
		return Info{PID: pid}, fmt.Errorf("procinfo: open process %d: %w", pid, err)
	}
	defer func() { _ = windows.CloseHandle(h) }()

	var exitCode uint32
	if err := windows.GetExitCodeProcess(h, &exitCode); err == nil && exitCode != winStillActive {
		return Info{PID: pid, Alive: false}, nil
	}

	info := Info{
		PID:   pid,
		Alive: true,
	}

	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err == nil {
		// Guard against a terminated process whose exit code happened to be
		// STILL_ACTIVE (259) while a handle remained open.
		if exit.LowDateTime != 0 || exit.HighDateTime != 0 {
			return Info{PID: pid, Alive: false}, nil
		}
		info.StartID = strconv.FormatInt(creation.Nanoseconds(), 10)
	}

	if exePath, eerr := queryFullProcessImageName(h); eerr == nil {
		info.ExePath = exePath
		if exePath != "" {
			info.ExeBase = filepath.Base(exePath)
		}
	}

	// Avoid WMI bloat and fragile cross-bitness PEB reads for remote processes:
	// populate Cmdline directly for self, leaving remote Cmdline nil (Tier-2 on
	// Windows relies on exact 100ns creation time, PID, exe path, and socket/Job
	// containment).
	if pid == os.Getpid() {
		info.Cmdline = append([]string(nil), os.Args...)
	}

	return info, nil
}

func processCmdlineOS(pid int) ([]string, error) {
	if pid == os.Getpid() {
		return append([]string(nil), os.Args...), nil
	}
	return nil, ErrCmdlineUnavailable
}

func queryFullProcessImageName(h windows.Handle) (string, error) {
	size := uint32(1024)
	for size <= 32768 {
		buf := make([]uint16, size)
		n := size
		err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n)
		if err == nil {
			return windows.UTF16ToString(buf[:n]), nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			return "", err
		}
		size *= 2
	}
	return "", windows.ERROR_INSUFFICIENT_BUFFER
}

func listenerPIDOS(port int) (int, error) {
	var size uint32
	r, _, _ := procGetExtendedTcpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		winAFInet,
		winTCPTableOwnerPIDListen,
		0,
	)
	if r != 0 && windows.Errno(r) != windows.ERROR_INSUFFICIENT_BUFFER {
		return 0, fmt.Errorf("procinfo: GetExtendedTcpTable size query failed: %w", windows.Errno(r))
	}
	if r == 0 || size == 0 {
		return 0, nil
	}

	var buf []byte
	for attempt := 0; attempt < 4; attempt++ {
		if size == 0 {
			return 0, nil
		}
		allocSize := size + 4096
		if allocSize < size {
			allocSize = size
		}
		buf = make([]byte, allocSize)
		reqSize := allocSize
		r, _, _ = procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&reqSize)),
			0,
			winAFInet,
			winTCPTableOwnerPIDListen,
			0,
		)
		if r == 0 {
			if int(reqSize) < len(buf) {
				buf = buf[:reqSize]
			}
			break
		}
		size = reqSize
		if windows.Errno(r) != windows.ERROR_INSUFFICIENT_BUFFER {
			return 0, fmt.Errorf("procinfo: GetExtendedTcpTable failed: %w", windows.Errno(r))
		}
	}
	if r != 0 {
		return 0, fmt.Errorf("procinfo: GetExtendedTcpTable buffer retry exhausted: %w", windows.Errno(r))
	}
	if len(buf) < 4 {
		return 0, nil
	}

	numEntries := int(binary.LittleEndian.Uint32(buf[0:4]))
	var anyPID int
	for i := 0; i < numEntries; i++ {
		off := 4 + i*winMIBTCPRowOwnerPIDSize
		if off+winMIBTCPRowOwnerPIDSize > len(buf) {
			break
		}
		state := binary.LittleEndian.Uint32(buf[off : off+4])
		if state != winMIBTCPStateListen {
			continue
		}
		// LocalPort is stored in network byte order in the low 16 bits.
		localPort := int(buf[off+8])<<8 | int(buf[off+9])
		if localPort != port {
			continue
		}
		owningPID := int(binary.LittleEndian.Uint32(buf[off+20 : off+24]))
		if owningPID <= 0 {
			continue
		}
		// LocalAddr is stored in network byte order in bytes [off+4 : off+8].
		b0, b1, b2, b3 := buf[off+4], buf[off+5], buf[off+6], buf[off+7]
		if b0 == 127 && b1 == 0 && b2 == 0 && b3 == 1 {
			return owningPID, nil
		}
		if b0 == 0 && b1 == 0 && b2 == 0 && b3 == 0 && anyPID == 0 {
			anyPID = owningPID
		}
	}
	return anyPID, nil
}

func verifySocketOwnerOS(pid int, port int) error {
	lpid, err := listenerPIDOS(port)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("cannot verify TCP listener on port %d", port), err)
	}
	if lpid == 0 {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("no listening TCP socket found on port %d", port), nil)
	}
	if lpid != pid {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("port %d is owned by PID %d, expected %d", port, lpid, pid), nil)
	}
	return nil
}

func availableRAMMBOS() (int64, error) {
	var ms memoryStatusEx
	ms.Length = uint32(unsafe.Sizeof(ms))
	r, _, callErr := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms)))
	if r == 0 {
		return 0, fmt.Errorf("procinfo: GlobalMemoryStatusEx failed: %w", callErr)
	}
	return int64(ms.AvailPhys / (1024 * 1024)), nil
}

func intersectCPUAffinityOS(maxCPUs int) ([]int, error) {
	var procMask, sysMask uintptr
	r, _, callErr := procGetProcessAffinityMask.Call(
		uintptr(windows.CurrentProcess()),
		uintptr(unsafe.Pointer(&procMask)),
		uintptr(unsafe.Pointer(&sysMask)),
	)
	if r == 0 {
		return nil, fmt.Errorf("procinfo: GetProcessAffinityMask failed: %w", callErr)
	}
	cpus := make([]int, 0, maxCPUs)
	for i := 0; i < bits.UintSize && len(cpus) < maxCPUs; i++ {
		if procMask&(uintptr(1)<<uint(i)) != 0 {
			cpus = append(cpus, i)
		}
	}
	return cpus, nil
}

// IsProcessInJob reports whether pid is currently assigned to the Windows Job
// Object identified by jobHandle (or to any job when jobHandle == 0).
// Returns (false, nil) if pid does not exist.
func IsProcessInJob(pid int, jobHandle uintptr) (bool, error) {
	if pid <= 0 {
		return false, nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return false, nil
		}
		return false, fmt.Errorf("procinfo: open process %d for job check: %w", pid, err)
	}
	defer func() { _ = windows.CloseHandle(h) }()

	var inJob int32
	r, _, callErr := procIsProcessInJob.Call(uintptr(h), jobHandle, uintptr(unsafe.Pointer(&inJob)))
	if r == 0 {
		return false, fmt.Errorf("procinfo: IsProcessInJob(%d) failed: %w", pid, callErr)
	}
	return inJob != 0, nil
}
