package manager

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// errNotRunning means that the server has ended, or was asked to, before attach got
// the lock.
var errNotRunning = errors.New("the server does not run any more")

// attach returns a sandbox that is running already. Settings in opts that only a
// start can apply are stored for the next one, with a warning for each.
func (m *Manager) attach(ctx context.Context, inst sandbox.Instance, rt sandbox.RuntimeState, opts UpOptions) (UpResult, error) {
	warnings := m.settingsNotInUse(inst, rt, opts)

	opts.EngineDir = "" // The snapshots of the running server need the engine it runs on.
	stored := inst
	if applyMutableUpFlags(&stored, opts, inst.UpdatedAt); stored != inst {
		ilock, current, err := m.waitForInstanceLock(ctx, inst)
		if err != nil {
			return UpResult{}, err
		}
		inst = current
		if rt, err = m.Supervisor.Status(ctx, inst); err == nil && (rt.State != sandbox.StateRunning || rt.StopRequestedAt != nil) {
			err = errNotRunning
		}
		if err != nil {
			_ = ilock.Release()
			return UpResult{}, err
		}
		applyMutableUpFlags(&inst, opts, m.now())
		err = sandbox.WriteInstance(m.Layout.InstanceJSONPath(inst.ID), inst)
		_ = ilock.Release()
		if err != nil {
			return UpResult{}, err
		}
	}
	return m.buildUpResult(inst, rt, 0, 0, UpAttached, "", warnings)
}

// settingsNotInUse returns a warning for every setting in opts that the running
// server was not started with.
func (m *Manager) settingsNotInUse(inst sandbox.Instance, rt sandbox.RuntimeState, opts UpOptions) []string {
	used := rt.Settings
	if used == nil {
		used = sandbox.SettingsOf(inst)
	}
	var warnings []string
	nextStart := func(flag, value, now string) {
		warnings = append(warnings, fmt.Sprintf("%s %s takes effect at the next start, now it is %s; stop the sandbox with 'down' and start it again", flag, value, firstNonEmpty(now, "not set")))
	}
	if opts.Port > 0 && opts.Port != rt.Port {
		nextStart("--port", fmt.Sprint(opts.Port), fmt.Sprint(rt.Port))
	} else if opts.PortGiven && opts.Port == 0 && inst.PinnedPort > 0 {
		nextStart("--port", "0", fmt.Sprint(rt.Port))
	}
	if opts.RAM != "" && !sameSize(opts.RAM, used.RAM) {
		nextStart("--buffer-pool", opts.RAM, used.RAM)
	}
	if (opts.CPUs > 0 || opts.CPUsGiven) && opts.CPUs != used.CPUs {
		now := ""
		if used.CPUs > 0 {
			now = fmt.Sprint(used.CPUs)
		}
		nextStart("--cpus", fmt.Sprint(opts.CPUs), now)
	}
	if (opts.SQLMode != "" || opts.SQLModeGiven) && opts.SQLMode != used.SQLMode {
		nextStart("--sql-mode", firstNonEmpty(opts.SQLMode, "default"), used.SQLMode)
	}
	if opts.Timezone != "" && opts.Timezone != used.Timezone {
		nextStart("--timezone", opts.Timezone, used.Timezone)
	}
	if opts.TTL != "" && durationOf(opts.TTL) != durationOf(used.TTL) {
		nextStart("--ttl", opts.TTL, used.TTL)
	}
	if opts.IdleTTL != "" && durationOf(opts.IdleTTL) != durationOf(used.IdleTTL) {
		nextStart("--idle-ttl", opts.IdleTTL, used.IdleTTL)
	}
	if opts.EngineDir != "" {
		if dir, _ := m.engineLocation(inst); !sameFolder(dir, opts.EngineDir) {
			warnings = append(warnings, fmt.Sprintf("--engine-dir %s has no effect on the running sandbox, which uses %s; stop it with 'down' first", opts.EngineDir, firstNonEmpty(dir, "another one")))
		}
	}
	return warnings
}

func sameSize(a, b string) bool {
	an, aerr := sandbox.ValidateRAMSize(a)
	bn, berr := sandbox.ValidateRAMSize(b)
	return aerr == nil && berr == nil && an == bn
}

func durationOf(s string) time.Duration {
	d, _ := time.ParseDuration(strings.TrimSpace(s))
	return d
}

func sameFolder(a, b string) bool {
	ai, aerr := os.Stat(a)
	bi, berr := os.Stat(b)
	return aerr == nil && berr == nil && os.SameFile(ai, bi)
}

func checkCPUs(n int) error { return checkCPUsForOS(n, runtime.GOOS) }

func checkCPUsForOS(n int, goos string) error {
	if n < 0 {
		return sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid --cpus %d: must be >= 0", n), nil)
	}
	if n > 0 && goos == "darwin" {
		return sandbox.NewExitErrorWithHint(sandbox.ExitUsage, "--cpus works only on Windows and Linux", "leave --cpus out: macOS can't limit a program to some of the processors", nil)
	}
	return nil
}
