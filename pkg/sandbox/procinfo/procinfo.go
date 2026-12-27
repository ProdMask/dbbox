// Package procinfo provides pure-Go, zero-CGO process inspection, TCP listener
// ownership checks, two-tier destructive-action verification, and host RAM/CPU
// affinity helpers across Linux, macOS, and Windows.
package procinfo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

// CreateTimeTolerance bounds process creation timestamp drift allowed when
// comparing recorded timestamps against live OS values. A 2-second window
// absorbs Linux /proc/stat btime 1-second NTP granularity and clock-tick
// rounding while reliably rejecting PID reuse.
const CreateTimeTolerance = 2 * time.Second

// ErrCmdlineUnavailable indicates that a remote process's command line cannot
// be inspected without privileged/WMI APIs on the current platform.
var ErrCmdlineUnavailable = errors.New("procinfo: process command line unavailable")

// Info describes a live or exited OS process.
type Info struct {
	PID          int
	Alive        bool
	CreateTimeNS int64
	ExePath      string
	ExeBase      string
	Cmdline      []string
}

// Inspect returns OS process metadata for pid. If the process does not exist
// (or is already exited/zombie), Alive is false and err is nil.
func Inspect(pid int) (Info, error) {
	if pid <= 0 {
		return Info{PID: pid, Alive: false}, nil
	}
	return inspectOS(pid)
}

// ProcessCmdline returns the command-line argv slice for pid when inspectable
// on the current platform, or ErrCmdlineUnavailable if not supported.
func ProcessCmdline(pid int) ([]string, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("procinfo: invalid pid %d", pid)
	}
	return processCmdlineOS(pid)
}

// IsAlive reports whether pid is currently running and, when expectedCreateNS > 0,
// was created within CreateTimeTolerance of expectedCreateNS (guarding against
// OS PID reuse).
func IsAlive(pid int, expectedCreateNS int64) bool {
	if pid <= 0 {
		return false
	}
	info, err := Inspect(pid)
	if err != nil {
		// On permission denied for a foreign process: if we expected a specific
		// creation time, we cannot confirm identity, so treat as not our process.
		if expectedCreateNS > 0 {
			return false
		}
		return info.Alive
	}
	if !info.Alive {
		return false
	}
	if expectedCreateNS > 0 {
		return createTimeMatches(info.CreateTimeNS, expectedCreateNS)
	}
	return true
}

// ListenerPID returns the PID currently listening on 127.0.0.1:<port> (or
// 0.0.0.0:<port> if no loopback-specific listener exists). It returns (0, nil)
// if nothing is listening, or an ExitError(ExitRefusal) if a listener exists
// but its owner cannot be verified due to permissions / foreign UID.
func ListenerPID(port int) (int, error) {
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("procinfo: invalid port %d", port)
	}
	return listenerPIDOS(port)
}

// VerifySocketOwner confirms that pid owns a TCP listening socket on
// 127.0.0.1:<port> (or 0.0.0.0:<port>). Returns *sandbox.ExitError with
// ExitRefusal (3) on mismatch, missing listener, or permission denial.
func VerifySocketOwner(pid int, port int) error {
	if pid <= 0 {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("invalid database PID %d", pid), nil)
	}
	if port < 1 || port > 65535 {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("invalid database port %d", port), nil)
	}
	return verifySocketOwnerOS(pid, port)
}

// AvailableRAMMB returns the host's currently available physical memory in MiB.
func AvailableRAMMB() (int64, error) {
	return availableRAMMBOS()
}

// IntersectCPUAffinity queries the current process's inherited CPU affinity
// mask and returns the first maxCPUs available CPU IDs from that mask.
// Returns (nil, nil) if maxCPUs <= 0 or on platforms without CPU affinity
// pinning (macOS).
func IntersectCPUAffinity(maxCPUs int) ([]int, error) {
	if maxCPUs <= 0 {
		return nil, nil
	}
	return intersectCPUAffinityOS(maxCPUs)
}

// VerifyTier1PreSQL verifies Factors 1, 2, and 3 of Tier-1 ownership before
// issuing an in-DB SQL SHUTDOWN (Factor 4, @@datadir + owner_id, runs inside
// EngineDriver.VerifyOwnership):
//
//   - Factor 1: rt.DBPID is alive and its creation timestamp matches rt.DBCreateTimeNS.
//   - Factor 2: executable basename matches one of expectedExes (e.g. mysqld, mariadbd).
//   - Factor 3: TCP listener on 127.0.0.1:<rt.Port> is owned by rt.DBPID.
//
// Any failure returns *sandbox.ExitError with Code sandbox.ExitRefusal (3).
func VerifyTier1PreSQL(rt sandbox.RuntimeState, expectedExes []string) error {
	if rt.DBPID <= 0 {
		return sandbox.NewExitError(sandbox.ExitRefusal, "refusing operation: runtime state has no database PID", nil)
	}
	if rt.DBCreateTimeNS <= 0 {
		return sandbox.NewExitError(sandbox.ExitRefusal, "refusing operation: runtime state has no database process creation timestamp", nil)
	}
	if rt.Port < 1 || rt.Port > 65535 {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing operation: invalid runtime port %d", rt.Port), nil)
	}

	info, err := Inspect(rt.DBPID)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing operation: cannot inspect PID %d", rt.DBPID), err)
	}
	if !info.Alive {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing operation: database PID %d is not running", rt.DBPID), nil)
	}
	if !createTimeMatches(info.CreateTimeNS, rt.DBCreateTimeNS) {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing operation: PID %d creation time mismatch (possible PID reuse)", rt.DBPID), nil)
	}
	if !exeMatches(info.ExeBase, expectedExes) {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing operation: PID %d executable %q does not match expected %v", rt.DBPID, info.ExeBase, expectedExes), nil)
	}
	if err := VerifySocketOwner(rt.DBPID, rt.Port); err != nil {
		var ee *sandbox.ExitError
		if errors.As(err, &ee) && ee.Code == sandbox.ExitRefusal {
			return err
		}
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing operation: socket ownership check failed for PID %d on port %d", rt.DBPID, rt.Port), err)
	}
	return nil
}

// VerifyTier2ForceKill verifies process identity before an OS-level force kill
// (e.g., hung daemon unresponsive to SQL SHUTDOWN):
//
//   - Factor 1: rt.DBPID is alive and creation timestamp matches rt.DBCreateTimeNS.
//   - Factor 2: executable basename matches one of expectedExes.
//   - Factor 3: on Linux/macOS (and whenever Cmdline is inspectable on Windows),
//     the process argv must contain --datadir=<expectedDataDir>. For remote
//     Windows processes where WMI/PEB cmdline reads are avoided, verifies
//     rt.DataDir matches expectedDataDir and that no other PID owns rt.Port
//     (combining exact 100ns creation time, PID, exe path, and socket/Job
//     ownership).
//
// Any failure refuses with *sandbox.ExitError{Code: sandbox.ExitRefusal} (3).
func VerifyTier2ForceKill(rt sandbox.RuntimeState, expectedExes []string, expectedDataDir string) error {
	if rt.DBPID <= 0 {
		return sandbox.NewExitError(sandbox.ExitRefusal, "refusing force-kill: runtime state has no database PID", nil)
	}
	if rt.DBCreateTimeNS <= 0 {
		return sandbox.NewExitError(sandbox.ExitRefusal, "refusing force-kill: runtime state has no database process creation timestamp", nil)
	}
	if strings.TrimSpace(expectedDataDir) == "" {
		return sandbox.NewExitError(sandbox.ExitRefusal, "refusing force-kill: expected datadir is empty", nil)
	}

	info, err := Inspect(rt.DBPID)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing force-kill: cannot inspect PID %d", rt.DBPID), err)
	}
	if !info.Alive {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing force-kill: database PID %d is not running", rt.DBPID), nil)
	}
	if !createTimeMatches(info.CreateTimeNS, rt.DBCreateTimeNS) {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing force-kill: PID %d creation time mismatch (possible PID reuse)", rt.DBPID), nil)
	}
	if !exeMatches(info.ExeBase, expectedExes) {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing force-kill: PID %d executable %q does not match expected %v", rt.DBPID, info.ExeBase, expectedExes), nil)
	}

	if len(info.Cmdline) > 0 {
		if !cmdlineHasDataDir(info.Cmdline, expectedDataDir) {
			return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing force-kill: PID %d command line does not match datadir %q", rt.DBPID, expectedDataDir), nil)
		}
		return nil
	}

	// On Unix (Linux/macOS), cmdline inspection is mandatory for Tier-2.
	if runtime.GOOS != "windows" {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing force-kill: PID %d command line unavailable for datadir verification", rt.DBPID), ErrCmdlineUnavailable)
	}

	// On Windows for remote processes without WMI/PEB cmdline inspection:
	// require runtime state's recorded datadir to match expectedDataDir and
	// confirm a valid port with no foreign listener owning rt.Port.
	if rt.DataDir == "" || !pathsEqual(rt.DataDir, expectedDataDir) {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing force-kill: runtime datadir %q does not match expected %q", rt.DataDir, expectedDataDir), nil)
	}
	if rt.Port < 1 || rt.Port > 65535 {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing force-kill: invalid runtime port %d for listener verification", rt.Port), nil)
	}
	lpid, lerr := ListenerPID(rt.Port)
	if lerr != nil {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing force-kill: unable to verify listener on port %d", rt.Port), lerr)
	}
	if lpid != 0 && lpid != rt.DBPID {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing force-kill: port %d is owned by foreign PID %d (expected %d)", rt.Port, lpid, rt.DBPID), nil)
	}
	return nil
}

func createTimeMatches(actualNS, expectedNS int64) bool {
	if actualNS <= 0 || expectedNS <= 0 {
		return false
	}
	diff := actualNS - expectedNS
	if diff < 0 {
		diff = -diff
	}
	return diff <= int64(CreateTimeTolerance)
}

func exeMatches(exeBase string, expectedExes []string) bool {
	normActual := normalizeExeName(exeBase)
	if normActual == "" || len(expectedExes) == 0 {
		return false
	}
	for _, exp := range expectedExes {
		if normExp := normalizeExeName(exp); normExp != "" && normActual == normExp {
			return true
		}
	}
	return false
}

func normalizeExeName(name string) string {
	s := strings.TrimSpace(name)
	s = strings.TrimSuffix(s, " (deleted)")
	if s == "" {
		return ""
	}
	base := filepath.Base(s)
	if runtime.GOOS == "windows" {
		base = strings.ToLower(base)
		base = strings.TrimSuffix(base, ".exe")
	}
	return base
}

// cmdlineHasDataDir evaluates --datadir using last-flag-wins semantics matching
// MySQL/MariaDB server option parsing.
func cmdlineHasDataDir(cmdline []string, expectedDataDir string) bool {
	var lastVal string
	var found bool
	for i := 0; i < len(cmdline); i++ {
		arg := cmdline[i]
		if strings.HasPrefix(arg, "--datadir=") {
			lastVal = strings.TrimPrefix(arg, "--datadir=")
			found = true
		} else if arg == "--datadir" && i+1 < len(cmdline) {
			lastVal = cmdline[i+1]
			found = true
			i++
		}
	}
	return found && pathsEqual(lastVal, expectedDataDir)
}

func pathsEqual(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if compareCleanPaths(ca, cb) {
		return true
	}
	ra, errA := filepath.EvalSymlinks(ca)
	rb, errB := filepath.EvalSymlinks(cb)
	if errA == nil && errB == nil {
		return compareCleanPaths(filepath.Clean(ra), filepath.Clean(rb))
	}
	return false
}

func compareCleanPaths(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.ToSlash(a), filepath.ToSlash(b))
	}
	return a == b
}

// --- Pure cross-platform parsers (used by OS backends and unit tested everywhere) ---

// parseLinuxProcStat parses /proc/<pid>/stat safely even when the parenthesized
// comm field contains spaces or ')' characters. It returns field 3 (state) and
// field 22 (starttime in clock ticks since boot).
func parseLinuxProcStat(data []byte) (byte, int64, error) {
	trimmed := bytes.TrimSpace(data)
	rparen := bytes.LastIndexByte(trimmed, ')')
	if rparen < 0 || rparen+1 >= len(trimmed) {
		return 0, 0, errors.New("procinfo: malformed /proc/<pid>/stat")
	}
	fields := strings.Fields(string(trimmed[rparen+1:]))
	// fields[0] is field 3 (state); field 22 (starttime) is fields[19].
	if len(fields) < 20 || len(fields[0]) == 0 {
		return 0, 0, errors.New("procinfo: truncated /proc/<pid>/stat")
	}
	startTicks, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("procinfo: parse starttime: %w", err)
	}
	return fields[0][0], startTicks, nil
}

// parseLinuxProcNetTCP parses /proc/net/tcp for sockets in LISTEN state (0A)
// matching port on loopbackHex (e.g. "0100007F") or wildcard ("00000000").
func parseLinuxProcNetTCP(data []byte, port int, loopbackHex string) (exactInodes, anyInodes []string) {
	portHex := fmt.Sprintf("%04X", port)
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[0] == "sl" {
			continue
		}
		if !strings.EqualFold(fields[3], "0A") {
			continue
		}
		addrParts := strings.SplitN(fields[1], ":", 2)
		if len(addrParts) != 2 || !strings.EqualFold(addrParts[1], portHex) {
			continue
		}
		inode := fields[9]
		if inode == "" || inode == "0" {
			continue
		}
		switch {
		case strings.EqualFold(addrParts[0], loopbackHex):
			exactInodes = append(exactInodes, inode)
		case addrParts[0] == "00000000":
			anyInodes = append(anyInodes, inode)
		}
	}
	return exactInodes, anyInodes
}

// parseLinuxMeminfoAvailableMB parses /proc/meminfo and returns available RAM in MiB.
func parseLinuxMeminfoAvailableMB(data []byte) (int64, error) {
	var memAvailable, memFree, buffers, cached int64
	var hasAvailable, hasFree bool

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemAvailable:":
			memAvailable = val
			hasAvailable = true
		case "MemFree:":
			memFree = val
			hasFree = true
		case "Buffers:":
			buffers = val
		case "Cached:":
			cached = val
		}
	}
	if hasAvailable {
		return memAvailable / 1024, nil
	}
	if hasFree {
		return (memFree + buffers + cached) / 1024, nil
	}
	return 0, errors.New("procinfo: MemAvailable/MemFree not found in /proc/meminfo")
}

// parseDarwinProcArgs2 parses the raw byte buffer returned by macOS
// sysctl("kern.procargs2", pid) into executable path and argv slice.
func parseDarwinProcArgs2(raw []byte) (string, []string, error) {
	if len(raw) < 4 {
		return "", nil, errors.New("procinfo: kern.procargs2 buffer too short")
	}
	argc := int(binary.LittleEndian.Uint32(raw[:4]))
	if argc < 0 || argc > 1<<20 {
		return "", nil, fmt.Errorf("procinfo: implausible argc %d in kern.procargs2", argc)
	}
	buf := raw[4:]
	end := bytes.IndexByte(buf, 0)
	if end < 0 {
		return "", nil, errors.New("procinfo: unterminated exec_path in kern.procargs2")
	}
	execPath := string(buf[:end])
	pos := end + 1
	// Skip NUL padding bytes between exec_path and argv[0].
	for pos < len(buf) && buf[pos] == 0 {
		pos++
	}
	argv := make([]string, 0, argc)
	for len(argv) < argc && pos < len(buf) {
		n := bytes.IndexByte(buf[pos:], 0)
		if n < 0 {
			argv = append(argv, string(buf[pos:]))
			break
		}
		argv = append(argv, string(buf[pos:pos+n]))
		pos += n + 1
	}
	return execPath, argv, nil
}

// parseDarwinLsofListeners parses `lsof -nP -iTCP:<port> -sTCP:LISTEN -F p`
// (or `-F pn`) output and returns the best matching listener PID, preferring
// 127.0.0.1:<port> over *:<port>.
func parseDarwinLsofListeners(output []byte, port int) int {
	loopbackTarget := fmt.Sprintf("127.0.0.1:%d", port)
	wildcardStar := fmt.Sprintf("*:%d", port)
	wildcardZero := fmt.Sprintf("0.0.0.0:%d", port)

	var currentPID int
	var anyPID int
	var firstPID int
	var sawNameField bool

	for _, rawLine := range strings.Split(string(output), "\n") {
		line := strings.TrimSpace(rawLine)
		if len(line) < 2 {
			continue
		}
		switch line[0] {
		case 'p':
			if pid, err := strconv.Atoi(line[1:]); err == nil && pid > 0 {
				currentPID = pid
				if firstPID == 0 {
					firstPID = pid
				}
			}
		case 'n':
			sawNameField = true
			addr := line[1:]
			if currentPID <= 0 {
				continue
			}
			if addr == loopbackTarget {
				return currentPID
			}
			if (addr == wildcardStar || addr == wildcardZero) && anyPID == 0 {
				anyPID = currentPID
			}
		}
	}
	if anyPID > 0 {
		return anyPID
	}
	if !sawNameField {
		return firstPID
	}
	return 0
}

// parseDarwinVMStatAvailableMB parses macOS vm_stat output into available MiB.
func parseDarwinVMStatAvailableMB(data []byte) (int64, error) {
	var pageSize int64 = 4096
	var pages int64
	var matched bool

	for _, line := range strings.Split(string(data), "\n") {
		if idx := strings.Index(line, "page size of "); idx >= 0 {
			rest := line[idx+len("page size of "):]
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				if ps, err := strconv.ParseInt(fields[0], 10, 64); err == nil && ps > 0 {
					pageSize = ps
				}
			}
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		switch key {
		case "Pages free", "Pages inactive", "Pages speculative", "Pages purgeable":
			rawVal := strings.TrimSuffix(strings.TrimSpace(parts[1]), ".")
			if v, err := strconv.ParseInt(rawVal, 10, 64); err == nil && v >= 0 {
				pages += v
				matched = true
			}
		}
	}
	if !matched {
		return 0, errors.New("procinfo: failed to parse vm_stat page counts")
	}
	return (pages * pageSize) / (1024 * 1024), nil
}
