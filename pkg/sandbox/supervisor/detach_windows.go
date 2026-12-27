//go:build windows

package supervisor

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

// startDetachedProcess launches a detached background supervisor on Windows.
// It tries CREATE_BREAKAWAY_FROM_JOB first and retries without breakaway if
// the caller's Job Object forbids breakaway (ERROR_ACCESS_DENIED).
func startDetachedProcess(exe string, args, env []string, stdin, stdout, stderr *os.File) (*exec.Cmd, error) {
	baseFlags := uint32(windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP)

	build := func(flags uint32) *exec.Cmd {
		cmd := exec.Command(exe, args...)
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

	cmd := build(baseFlags | windows.CREATE_BREAKAWAY_FROM_JOB)
	err := cmd.Start()
	if err == nil {
		return cmd, nil
	}
	if !errors.Is(err, syscall.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, os.ErrPermission) {
		return nil, err
	}

	// Retry without CREATE_BREAKAWAY_FROM_JOB when parent Job forbids breakaway.
	cmd = build(baseFlags)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

func finishDetachedParent(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Release()
	}
}

func controlListen(_ sandbox.Layout, _ string) (net.Listener, string, string, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, "", "", err
	}
	return ln, "tcp", ln.Addr().String(), nil
}
