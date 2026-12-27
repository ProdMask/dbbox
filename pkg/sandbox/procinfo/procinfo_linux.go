//go:build linux

package procinfo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

func inspectOS(pid int) (Info, error) {
	statPath := fmt.Sprintf("/proc/%d/stat", pid)
	statData, err := os.ReadFile(statPath)
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
			return Info{PID: pid, Alive: false}, nil
		}
		return Info{PID: pid, Alive: true}, fmt.Errorf("procinfo: read %s: %w", statPath, err)
	}

	state, startTicks, err := parseLinuxProcStat(statData)
	if err != nil {
		return Info{PID: pid, Alive: true}, err
	}
	if state == 'Z' || state == 'X' || state == 'x' {
		return Info{PID: pid, Alive: false}, nil
	}

	info := Info{
		PID:   pid,
		Alive: true,
	}

	if btimeSec, berr := readLinuxBootTimeSec(); berr == nil && btimeSec > 0 {
		clkTck := linuxClkTck()
		startSec := startTicks / clkTck
		startRem := startTicks % clkTck
		info.CreateTimeNS = (btimeSec+startSec)*1_000_000_000 + (startRem*1_000_000_000)/clkTck
	}

	if exePath, eerr := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); eerr == nil {
		info.ExePath = exePath
		info.ExeBase = filepath.Base(strings.TrimSuffix(exePath, " (deleted)"))
	}

	if cmdline, cerr := readLinuxCmdline(pid); cerr == nil {
		info.Cmdline = cmdline
	}

	return info, nil
}

func processCmdlineOS(pid int) ([]string, error) {
	return readLinuxCmdline(pid)
}

func readLinuxCmdline(pid int) ([]string, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimRight(raw, "\x00")
	if len(raw) == 0 {
		return nil, nil
	}
	parts := bytes.Split(raw, []byte{0})
	argv := make([]string, len(parts))
	for i, p := range parts {
		argv[i] = string(p)
	}
	return argv, nil
}

func readLinuxBootTimeSec() (int64, error) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "btime ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				return strconv.ParseInt(fields[1], 10, 64)
			}
		}
	}
	return 0, errors.New("procinfo: btime not found in /proc/stat")
}

func linuxClkTck() int64 {
	const atClkTck = 17
	raw, err := os.ReadFile("/proc/self/auxv")
	if err == nil {
		wordSize := int(unsafe.Sizeof(uintptr(0)))
		step := wordSize * 2
		for off := 0; off+step <= len(raw); off += step {
			var tag, val uint64
			if wordSize == 8 {
				tag = binary.NativeEndian.Uint64(raw[off : off+8])
				val = binary.NativeEndian.Uint64(raw[off+8 : off+16])
			} else {
				tag = uint64(binary.NativeEndian.Uint32(raw[off : off+4]))
				val = uint64(binary.NativeEndian.Uint32(raw[off+4 : off+8]))
			}
			if tag == 0 {
				break
			}
			if tag == atClkTck && val > 0 {
				return int64(val)
			}
		}
	}
	return 100
}

func linuxLoopbackHex() string {
	v := binary.NativeEndian.Uint32([]byte{127, 0, 0, 1})
	return fmt.Sprintf("%08X", v)
}

func verifySocketOwnerOS(pid int, port int) error {
	data, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRefusal, "cannot read /proc/net/tcp for socket ownership verification", err)
	}
	exactInodes, anyInodes := parseLinuxProcNetTCP(data, port, linuxLoopbackHex())
	if len(exactInodes) == 0 && len(anyInodes) == 0 {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("no listening TCP socket found on port %d", port), nil)
	}

	targetInodes := exactInodes
	if len(targetInodes) == 0 {
		targetInodes = anyInodes
	}
	targets := make(map[string]struct{}, len(targetInodes))
	for _, ino := range targetInodes {
		targets["socket:["+ino+"]"] = struct{}{}
	}

	fdDir := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		if os.IsPermission(err) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("permission denied inspecting %s (possible foreign UID)", fdDir), err)
		}
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("cannot inspect %s", fdDir), err)
	}
	for _, ent := range entries {
		link, lerr := os.Readlink(filepath.Join(fdDir, ent.Name()))
		if lerr != nil {
			continue
		}
		if _, ok := targets[link]; ok {
			return nil
		}
	}
	return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("PID %d does not own listening socket on port %d", pid, port), nil)
}

func listenerPIDOS(port int) (int, error) {
	data, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return 0, fmt.Errorf("procinfo: read /proc/net/tcp: %w", err)
	}
	exactInodes, anyInodes := parseLinuxProcNetTCP(data, port, linuxLoopbackHex())
	if len(exactInodes) == 0 && len(anyInodes) == 0 {
		return 0, nil
	}

	exactSet := make(map[string]struct{}, len(exactInodes))
	for _, ino := range exactInodes {
		exactSet["socket:["+ino+"]"] = struct{}{}
	}
	anySet := make(map[string]struct{}, len(anyInodes))
	for _, ino := range anyInodes {
		anySet["socket:["+ino+"]"] = struct{}{}
	}

	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, fmt.Errorf("procinfo: read /proc: %w", err)
	}

	var anyPID int
	var sawPermDenied bool

	for _, pe := range procEntries {
		if !pe.IsDir() {
			continue
		}
		pid, perr := strconv.Atoi(pe.Name())
		if perr != nil || pid <= 0 {
			continue
		}
		fdDir := fmt.Sprintf("/proc/%d/fd", pid)
		fds, ferr := os.ReadDir(fdDir)
		if ferr != nil {
			if os.IsPermission(ferr) || errors.Is(ferr, unix.EACCES) || errors.Is(ferr, unix.EPERM) {
				sawPermDenied = true
			}
			continue
		}
		for _, fd := range fds {
			link, lerr := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if lerr != nil {
				continue
			}
			if _, ok := exactSet[link]; ok {
				return pid, nil
			}
			if _, ok := anySet[link]; ok && anyPID == 0 {
				anyPID = pid
			}
		}
	}

	if len(exactInodes) > 0 && sawPermDenied {
		return 0, sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("loopback listener exists on 127.0.0.1:%d but owning process could not be verified (permission denied / foreign UID)", port), os.ErrPermission)
	}
	if anyPID > 0 {
		return anyPID, nil
	}
	if sawPermDenied {
		return 0, sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("listener exists on port %d but owning process could not be verified (permission denied / foreign UID)", port), os.ErrPermission)
	}
	return 0, nil
}

func availableRAMMBOS() (int64, error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, fmt.Errorf("procinfo: read /proc/meminfo: %w", err)
	}
	return parseLinuxMeminfoAvailableMB(data)
}

func intersectCPUAffinityOS(maxCPUs int) ([]int, error) {
	var mask unix.CPUSet
	if err := unix.SchedGetaffinity(0, &mask); err != nil {
		return nil, fmt.Errorf("procinfo: sched_getaffinity: %w", err)
	}
	cpus := make([]int, 0, maxCPUs)
	for cpu := 0; cpu < 1024 && len(cpus) < maxCPUs; cpu++ {
		if mask.IsSet(cpu) {
			cpus = append(cpus, cpu)
		}
	}
	return cpus, nil
}
