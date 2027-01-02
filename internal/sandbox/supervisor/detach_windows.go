//go:build windows

package supervisor

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// startDetachedProcess launches a detached background supervisor on Windows in
// dir. It tries CREATE_BREAKAWAY_FROM_JOB first and retries without breakaway if
// the caller's Job Object forbids breakaway (ERROR_ACCESS_DENIED).
// stopsWithCaller is true when that job then ends the supervisor, too.
func startDetachedProcess(exe, dir string, args, env []string, stdin, stdout, stderr *os.File) (cmd *exec.Cmd, stopsWithCaller bool, err error) {
	baseFlags := uint32(windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP)

	build := func(flags uint32) *exec.Cmd {
		cmd := exec.Command(exe, args...)
		cmd.Dir = dir
		cmd.Stdin = stdin
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		if len(env) > 0 {
			cmd.Env = env
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags: flags,
		}
		return cmd
	}

	cmd = build(baseFlags | windows.CREATE_BREAKAWAY_FROM_JOB)
	err = cmd.Start()
	if err == nil {
		return cmd, false, nil
	}
	if !errors.Is(err, syscall.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, os.ErrPermission) {
		return nil, false, err
	}

	// Retry without CREATE_BREAKAWAY_FROM_JOB when parent Job forbids breakaway.
	cmd = build(baseFlags)
	if err := cmd.Start(); err != nil {
		return nil, false, err
	}
	return cmd, jobEndsItsProcesses(), nil
}

// jobEndsItsProcesses reports whether the job of this process kills everything in
// it when it is closed. Terminals also use jobs that don't. A second job around
// this one can't be seen.
func jobEndsItsProcesses() bool {
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	err := windows.QueryInformationJobObject(0, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil)
	return err == nil && info.BasicLimitInformation.LimitFlags&windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE != 0
}

func finishDetachedParent(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Release()
	}
}

// terminatePID has no counterpart to SIGTERM on Windows.
func terminatePID(int) error {
	return errors.ErrUnsupported
}

func controlListen(_ sandbox.Layout, _ string) (net.Listener, string, string, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, "", "", err
	}
	return ln, "tcp", ln.Addr().String(), nil
}
