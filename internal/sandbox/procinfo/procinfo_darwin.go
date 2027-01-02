//go:build darwin

package procinfo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

const (
	darwinProcZombie = 5 // SZOMB from <sys/proc.h>
	darwinCmdTimeout = 5 * time.Second
)

func inspectOS(pid int) (Info, error) {
	kps, err := unix.SysctlKinfoProcSlice("kern.proc.pid", pid)
	if err != nil {
		if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
			return Info{PID: pid, Alive: false}, nil
		}
		return Info{PID: pid}, fmt.Errorf("procinfo: sysctl kern.proc.pid %d: %w", pid, err)
	}
	if len(kps) == 0 {
		return Info{PID: pid, Alive: false}, nil
	}
	kp := kps[0]
	if int(kp.Proc.P_pid) != pid || kp.Proc.P_stat == darwinProcZombie {
		return Info{PID: pid, Alive: false}, nil
	}

	info := Info{
		PID:     pid,
		Alive:   true,
		StartID: strconv.FormatInt(kp.Proc.P_starttime.Sec*1_000_000_000+int64(kp.Proc.P_starttime.Usec)*1_000, 10),
	}

	if raw, perr := unix.SysctlRaw("kern.procargs2", pid); perr == nil {
		if execPath, argv, aerr := parseDarwinProcArgs2(raw); aerr == nil {
			info.ExePath = execPath
			if execPath != "" {
				info.ExeBase = filepath.Base(execPath)
			}
			info.Cmdline = argv
		}
	}

	return info, nil
}

func processCmdlineOS(pid int) ([]string, error) {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return nil, fmt.Errorf("procinfo: sysctl kern.procargs2 %d: %w", pid, err)
	}
	_, argv, err := parseDarwinProcArgs2(raw)
	return argv, err
}

func resolveDarwinTool(absPath, fallback string) string {
	if st, err := os.Stat(absPath); err == nil && !st.IsDir() {
		return absPath
	}
	return fallback
}

func listenerPIDOS(port int) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), darwinCmdTimeout)
	defer cancel()

	// Zero-CGO listener lookup via lsof with concurrent stdout/stderr draining.
	lsofBin := resolveDarwinTool("/usr/sbin/lsof", "lsof")
	cmd := exec.CommandContext(ctx, lsofBin, "-nP", fmt.Sprintf("-iTCP:%d", port), "-sTCP:LISTEN", "-F", "pn")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		// lsof exits with status 1 and empty stdout when no matching sockets exist.
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && stdout.Len() == 0 {
			errText := strings.TrimSpace(stderr.String())
			if errText == "" {
				return 0, nil
			}
		}
		if ctx.Err() != nil {
			return 0, fmt.Errorf("procinfo: lsof timed out for port %d: %w", port, ctx.Err())
		}
		return 0, fmt.Errorf("procinfo: lsof port %d failed (%s): %w", port, strings.TrimSpace(stderr.String()), err)
	}

	return parseDarwinLsofListeners(stdout.Bytes(), port), nil
}

func verifySocketOwnerOS(pid int, port int) error {
	lpid, err := listenerPIDOS(port)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("cannot verify listener on port %d", port), err)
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
	ctx, cancel := context.WithTimeout(context.Background(), darwinCmdTimeout)
	defer cancel()

	vmStatBin := resolveDarwinTool("/usr/bin/vm_stat", "vm_stat")
	cmd := exec.CommandContext(ctx, vmStatBin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		if mb, perr := parseDarwinVMStatAvailableMB(stdout.Bytes()); perr == nil {
			return mb, nil
		}
	}

	// Fallback: report physical memory from sysctl hw.memsize if vm_stat is unavailable.
	total, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return 0, fmt.Errorf("procinfo: vm_stat and sysctl hw.memsize failed: %w", err)
	}
	return int64(total / (1024 * 1024)), nil
}

func intersectCPUAffinityOS(_ int) ([]int, error) {
	// macOS does not support binding threads/processes to fixed logical CPU masks.
	return nil, nil
}
