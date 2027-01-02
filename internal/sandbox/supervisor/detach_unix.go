//go:build unix

package supervisor

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func startDetachedProcess(exe, dir string, args, env []string, stdin, stdout, stderr *os.File) (cmd *exec.Cmd, stopsWithCaller bool, err error) {
	cmd = exec.Command(exe, args...)
	cmd.Dir = dir
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if len(env) > 0 {
		cmd.Env = env
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
	if err := cmd.Start(); err != nil {
		return nil, false, err
	}
	return cmd, false, nil
}

func finishDetachedParent(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	// Reap the detached child asynchronously if the caller stays alive
	// (e.g. long-lived embedder or test binary) to avoid zombie entries.
	go func() {
		_ = cmd.Wait()
	}()
}

func controlListen(layout sandbox.Layout, instanceID string) (net.Listener, string, string, error) {
	sockPath, err := layout.ControlSocketPath(instanceID)
	if err != nil {
		return nil, "", "", err
	}
	if sockPath == "" {
		return nil, "", "", fmt.Errorf("empty Unix control socket path for %s", instanceID)
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, "", "", err
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, "", "", err
	}
	return ln, "unix", sockPath, nil
}

// terminatePID asks a server to shut down, like SQL SHUTDOWN does.
func terminatePID(pid int) error {
	if pid <= 0 {
		return unix.ESRCH
	}
	return unix.Kill(pid, unix.SIGTERM)
}

// openOwnerOnlyAppendLog ensures the parent log directory is owner-only without
// symlinks, opens path with O_NOFOLLOW|O_CREAT|O_WRONLY|O_APPEND|O_CLOEXEC,
// verifies it is a regular file, and enforces strict 0600 permissions.
func openOwnerOnlyAppendLog(path string) (*os.File, error) {
	if err := sandbox.EnsureOwnerOnlyDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("supervisor: prepare log dir for %q: %w", path, err)
	}
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_WRONLY|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("supervisor: open log %q without following symlinks: %w", path, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("supervisor: fstat log %q: %w", path, err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("supervisor: refusing non-regular log file %q", path)
	}
	if err := unix.Fchmod(fd, 0o600); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("supervisor: fchmod 0600 log %q: %w", path, err)
	}
	if err := sandbox.EnforceOwnerOnlyFile(path); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("supervisor: enforce owner-only permissions on %q: %w", path, err)
	}
	return os.NewFile(uintptr(fd), path), nil
}
