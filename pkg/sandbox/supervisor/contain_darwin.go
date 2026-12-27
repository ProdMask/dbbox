//go:build darwin

package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/procinfo"
)

type darwinContainedDaemon struct {
	pid          int
	createTimeNS int64
	done         chan struct{}
	exitCode     int
	waitErr      error
	closeOnce    sync.Once
}

// spawnContainedDaemon launches the database daemon with stdin=/dev/null,
// stdout/stderr redirected to error.log, and Setpgid=true. On macOS, Mode A
// calls this inside the watch-first __watch sidecar process.
func spawnContainedDaemon(cfg spawnConfig) (containedDaemon, error) {
	if cfg.Bin == "" {
		return nil, errors.New("supervisor: empty daemon binary path")
	}

	devNull, err := os.OpenFile(os.DevNull, os.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("supervisor: open /dev/null: %w", err)
	}
	errLog, err := openOwnerOnlyAppendLog(cfg.ErrorLogPath)
	if err != nil {
		_ = devNull.Close()
		return nil, err
	}

	cmd := exec.Command(cfg.Bin, cfg.Args...)
	cmd.Stdin = devNull
	cmd.Stdout = errLog
	cmd.Stderr = errLog
	if len(cfg.ExtraEnv) > 0 {
		cmd.Env = append(append([]string(nil), os.Environ()...), cfg.ExtraEnv...)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}

	if err := cmd.Start(); err != nil {
		_ = devNull.Close()
		_ = errLog.Close()
		return nil, fmt.Errorf("supervisor: start daemon %q: %w", cfg.Bin, err)
	}
	_ = devNull.Close()
	_ = errLog.Close()

	pid := cmd.Process.Pid
	info, _ := procinfo.Inspect(pid)
	d := &darwinContainedDaemon{
		pid:          pid,
		createTimeNS: info.CreateTimeNS,
		done:         make(chan struct{}),
	}

	go func() {
		waitErr := cmd.Wait()
		if waitErr != nil {
			var ee *exec.ExitError
			if errors.As(waitErr, &ee) {
				d.exitCode = ee.ExitCode()
			} else {
				d.exitCode = 1
			}
			d.waitErr = waitErr
		}
		close(d.done)
	}()

	return d, nil
}

func (d *darwinContainedDaemon) PID() int              { return d.pid }
func (d *darwinContainedDaemon) CreateTimeNS() int64   { return d.createTimeNS }
func (d *darwinContainedDaemon) JobHandle() uintptr    { return 0 }
func (d *darwinContainedDaemon) Done() <-chan struct{} { return d.done }

func (d *darwinContainedDaemon) ExitStatus() (int, error) {
	<-d.done
	return d.exitCode, d.waitErr
}

func (d *darwinContainedDaemon) ForceKill() error {
	if isDoneClosed(d.done) {
		return nil
	}
	if d.pid > 0 {
		_ = unix.Kill(-d.pid, unix.SIGKILL)
		_ = unix.Kill(d.pid, unix.SIGKILL)
	}
	<-d.done
	return nil
}

func (d *darwinContainedDaemon) Close() error {
	d.closeOnce.Do(func() {
		if !isDoneClosed(d.done) {
			_ = d.ForceKill()
		}
		<-d.done
	})
	return nil
}

// runEphemeralOS implements watch-first Mode A on macOS: it spawns the
// watchdog sidecar FIRST with an inherited stdin pipe, and the watchdog spawns
// and directly owns the database daemon. If the parent CLI exits or receives
// SIGKILL, stdin hits immediate EOF and the watchdog shuts down and cleans up
// the daemon without any pre-watcher orphan window.
func (m *Manager) runEphemeralOS(ctx context.Context, inst sandbox.Instance, onReady func(sandbox.RuntimeState) error) error {
	exe, err := m.executablePath()
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "resolve executable path for macOS watchdog", err)
	}

	watchCmd := m.WatchCmd
	if len(watchCmd) == 0 {
		watchCmd = []string{"__watch"}
	}
	args := make([]string, 0, len(watchCmd)+4)
	args = append(args, watchCmd...)
	args = append(args, "--instance", inst.ID)
	if inst.LastPort > 0 {
		args = append(args, "--preferred-port", strconv.Itoa(inst.LastPort))
	}

	bootTimeout := parseDurationOrDefault(inst.BootTimeout, defaultBootTimeout)
	bootCtx, cancelBoot := context.WithTimeout(ctx, bootTimeout)
	defer cancelBoot()

	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "create watchdog stdin pipe", err)
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		return sandbox.NewExitError(sandbox.ExitRuntime, "create watchdog readiness pipe", err)
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = readyR.Close()
		_ = readyW.Close()
		return sandbox.NewExitError(sandbox.ExitRuntime, "open /dev/null for watchdog stderr", err)
	}

	cmd := exec.Command(exe, args...)
	cmd.Stdin = stdinR
	cmd.Stdout = readyW
	cmd.Stderr = devNull
	if env := m.childEnv(); len(env) > 0 {
		cmd.Env = env
	}
	// Run watchdog in its own session so terminal SIGINT goes to parent CLI
	// first while parent controls graceful teardown via stdin pipe closure.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	startErr := cmd.Start()
	_ = stdinR.Close()
	_ = readyW.Close()
	_ = devNull.Close()
	if startErr != nil {
		_ = stdinW.Close()
		_ = readyR.Close()
		return sandbox.NewExitError(sandbox.ExitRuntime, "launch macOS watchdog", startErr)
	}

	defer func() {
		_ = stdinW.Close()
		waitCmdWithTimeout(cmd, defaultWatchGrace+10*time.Second)
	}()

	type readResult struct {
		data []byte
		err  error
	}
	readCh := make(chan readResult, 1)
	go func() {
		data, rerr := io.ReadAll(io.LimitReader(readyR, 1<<20))
		readCh <- readResult{data: data, err: rerr}
	}()

	var res readResult
	select {
	case res = <-readCh:
		_ = readyR.Close()
	case <-bootCtx.Done():
		_ = stdinW.Close()
		_ = readyR.Close()
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("ephemeral sandbox %q boot cancelled", inst.Name), bootCtx.Err())
	}

	if res.err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "read watchdog readiness frame", res.err)
	}
	trimmed := strings.TrimSpace(string(res.data))
	if trimmed == "" {
		return sandbox.NewExitError(sandbox.ExitRuntime, "watchdog exited before reporting readiness", nil)
	}

	var frame ReadinessFrame
	if err := json.Unmarshal([]byte(trimmed), &frame); err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "decode watchdog readiness frame", err)
	}
	if !frame.OK {
		code := frame.ExitCode
		if code <= 0 {
			code = sandbox.ExitRuntime
		}
		return sandbox.NewExitErrorWithHint(code, frame.Error, frame.Hint, nil)
	}

	if onReady != nil {
		return onReady(frame.Runtime)
	}
	<-ctx.Done()
	return ctx.Err()
}

func forceKillPID(pid int) error {
	if pid <= 0 {
		return nil
	}
	if err := unix.Kill(pid, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}
