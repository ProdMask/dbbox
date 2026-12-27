//go:build linux

package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/procinfo"
)

type linuxContainedDaemon struct {
	pid          int
	createTimeNS int64
	done         chan struct{}
	exitCode     int
	waitErr      error
	closeOnce    sync.Once
}

// spawnContainedDaemon starts and waits on the database daemon inside a
// dedicated goroutine pinned via runtime.LockOSThread() with
// SysProcAttr{Pdeathsig: unix.SIGKILL, Setpgid: true}. Keeping the spawning
// OS thread alive until cmd.Wait() finishes prevents Go thread parking/exit
// from triggering spurious PR_SET_PDEATHSIG delivery.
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
		Pdeathsig: unix.SIGKILL,
		Setpgid:   true,
	}

	type startResult struct {
		pid          int
		createTimeNS int64
		err          error
	}
	startCh := make(chan startResult, 1)
	d := &linuxContainedDaemon{
		done: make(chan struct{}),
	}

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		if err := cmd.Start(); err != nil {
			_ = devNull.Close()
			_ = errLog.Close()
			startCh <- startResult{err: err}
			close(d.done)
			return
		}
		_ = devNull.Close()
		_ = errLog.Close()

		pid := cmd.Process.Pid
		if cfg.CPUs > 0 {
			applyLinuxCPUAffinity(pid, cfg.CPUs)
		}
		info, _ := procinfo.Inspect(pid)
		startCh <- startResult{pid: pid, createTimeNS: info.CreateTimeNS}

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

	res := <-startCh
	if res.err != nil {
		return nil, fmt.Errorf("supervisor: start daemon %q: %w", cfg.Bin, res.err)
	}
	d.pid = res.pid
	d.createTimeNS = res.createTimeNS
	return d, nil
}

func applyLinuxCPUAffinity(pid, maxCPUs int) {
	cpus, err := procinfo.IntersectCPUAffinity(maxCPUs)
	if err != nil || len(cpus) == 0 {
		return
	}
	var set unix.CPUSet
	for _, cpu := range cpus {
		set.Set(cpu)
	}
	_ = unix.SchedSetaffinity(pid, &set)
}

func (d *linuxContainedDaemon) PID() int              { return d.pid }
func (d *linuxContainedDaemon) CreateTimeNS() int64   { return d.createTimeNS }
func (d *linuxContainedDaemon) JobHandle() uintptr    { return 0 }
func (d *linuxContainedDaemon) Done() <-chan struct{} { return d.done }

func (d *linuxContainedDaemon) ExitStatus() (int, error) {
	<-d.done
	return d.exitCode, d.waitErr
}

func (d *linuxContainedDaemon) ForceKill() error {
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

func (d *linuxContainedDaemon) Close() error {
	d.closeOnce.Do(func() {
		if !isDoneClosed(d.done) {
			_ = d.ForceKill()
		}
		<-d.done
	})
	return nil
}

func (m *Manager) runEphemeralOS(ctx context.Context, inst sandbox.Instance, onReady func(sandbox.RuntimeState) error) error {
	return m.runEphemeralDirect(ctx, inst, onReady)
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
