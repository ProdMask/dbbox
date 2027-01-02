package manager

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// SQLModeOption reads a sql_mode as users give it. "default" stands for the mode
// that the server has by itself, and is given although mode is empty then.
func SQLModeOption(s string) (mode string, given bool) {
	s = strings.TrimSpace(s)
	if strings.EqualFold(s, "default") {
		return "", true
	}
	return s, s != ""
}

// undoTimeout is how long a start that has failed waits for the lock.
var undoTimeout = 15 * time.Second

// undoSettings takes back what "up" has stored before a start that has failed.
// Otherwise every later start would fail with settings that nobody asks for any more.
// before is the instance as it was, after as this command has written it.
func (m *Manager) undoSettings(before, after sandbox.Instance) {
	undone := after
	flags := putBack(&undone, before, after)
	if undone == after {
		return
	}
	// Not the context of the command: it may have ended.
	ctx, cancel := context.WithTimeout(context.Background(), undoTimeout)
	defer cancel()
	err := func() error {
		ilock, now, err := acquireExistingInstanceLock(ctx, m.Layout, after.ID, after.Name)
		if err != nil {
			return err
		}
		defer func() { _ = ilock.Release() }()
		rt, err := m.Supervisor.Status(ctx, now)
		if err == nil && rt.State == sandbox.StateRunning {
			err = errors.New("its server runs")
		}
		if err != nil {
			return err
		}
		putBack(&now, before, after)
		return sandbox.WriteInstance(m.Layout.InstanceJSONPath(now.ID), now)
	}()
	if err != nil && len(flags) > 0 && !errors.Is(err, errInstanceRemovedConcurrently) {
		m.warn(fmt.Sprintf("the start has failed, but sandbox %q keeps the new settings for the next one (%s): %v", after.Name, strings.Join(flags, ", "), err))
	}
}

// putBack gives each setting of now that differs between before and after its value
// of before, unless somebody has changed it since after. It returns the flags of
// these settings.
func putBack(now *sandbox.Instance, before, after sandbox.Instance) (flags []string) {
	note := func(changed bool, flag string) {
		if changed {
			flags = append(flags, flag)
		}
	}
	note(putBackField(&now.PinnedPort, before.PinnedPort, after.PinnedPort), "--port")
	putBackField(&now.LastPort, before.LastPort, after.LastPort)
	note(putBackField(&now.RAM, before.RAM, after.RAM), "--buffer-pool")
	note(putBackField(&now.CPUs, before.CPUs, after.CPUs), "--cpus")
	note(putBackField(&now.MinFreeRAMMB, before.MinFreeRAMMB, after.MinFreeRAMMB), "--min-free-ram")
	note(putBackField(&now.SQLMode, before.SQLMode, after.SQLMode), "--sql-mode")
	note(putBackField(&now.Timezone, before.Timezone, after.Timezone), "--timezone")
	note(putBackField(&now.BootTimeout, before.BootTimeout, after.BootTimeout), "--boot-timeout")
	note(putBackField(&now.TTL, before.TTL, after.TTL), "--ttl")
	note(putBackField(&now.IdleTTL, before.IdleTTL, after.IdleTTL), "--idle-ttl")
	note(putBackField(&now.EngineDir, before.EngineDir, after.EngineDir), "--engine-dir")
	putBackField(&now.Version, before.Version, after.Version)
	return flags
}

func putBackField[T comparable](now *T, before, after T) (changed bool) {
	if before == after {
		return false
	}
	if *now == after {
		*now = before
	}
	return true
}

// explainSQLMode adds to the error of a start what to do about the sql_mode, if the
// server has named it in the part of its log that begins at from. given tells that it
// comes from this command and is not stored afterwards.
func explainSQLMode(err error, inst sandbox.Instance, given bool, logPath string, from int64) error {
	if inst.SQLMode == "" {
		return err
	}
	f, openErr := os.Open(logPath)
	if openErr != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	logged, _ := io.ReadAll(io.NewSectionReader(f, from, 1<<20))
	if !strings.Contains(strings.ReplaceAll(string(logged), "-", "_"), "sql_mode") {
		return err
	}
	if given {
		return addHint(err, fmt.Sprintf("the server does not take the sql_mode %q; the sandbox keeps the one that it had", inst.SQLMode))
	}
	return addHint(err, fmt.Sprintf("the sql_mode is %q, '--sql-mode default' switches back to that of the server", inst.SQLMode))
}
