package manager

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/port"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
	"github.com/ProdMask/dbbox/internal/sandbox/snapshot"
)

// cloneTemplate copies a template under its lock: another command may find that
// it is damaged and make it new.
func (m *Manager) cloneTemplate(ctx context.Context, tplDataDir, dataDir string) (snapshot.CloneStats, error) {
	key := filepath.Base(filepath.Dir(tplDataDir))
	lock, err := flock.Acquire(ctx, m.Layout.TemplateLockPath(key))
	if err != nil {
		return snapshot.CloneStats{}, err
	}
	defer func() { _ = lock.Release() }()
	return m.cloneDir(ctx, tplDataDir, dataDir)
}

// startFirst starts a new sandbox. When the server does not start with the
// template of an earlier command, the template is made new once: a copy of it
// may be damaged in a way that the list of its files does not show.
func (m *Manager) startFirst(ctx context.Context, inst sandbox.Instance, prep freshPrep, start func() error) error {
	err := start()
	if err == nil || !m.blameTemplate(ctx, inst, prep, err) {
		return err
	}
	m.warn(fmt.Sprintf("the first start failed, trying again with a new template of %s %s: %v", inst.Engine, inst.Version, err))
	if retryErr := m.renewData(ctx, inst, prep); retryErr != nil {
		return errors.Join(err, retryErr)
	}
	return start()
}

// blameTemplate reports whether a failed first start may come from the template.
// It does not when the template is as old as this command, when the server never
// ran or took too long, or when its port was taken.
func (m *Manager) blameTemplate(ctx context.Context, inst sandbox.Instance, prep freshPrep, err error) bool {
	if prep.oldTemplate.IsZero() || ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	log, _ := os.ReadFile(m.Layout.ErrorLogPath(inst.ID))
	return strings.TrimSpace(string(log)) != "" && !port.IsBindConflictError(string(log))
}

// renewData gives a sandbox that never started the files of a new template.
func (m *Manager) renewData(ctx context.Context, inst sandbox.Instance, prep freshPrep) error {
	tplDataDir, err := m.ensureTemplate(ctx, m.Layout, prep.driver, prep.resolved.BaseDir,
		sandbox.EngineSpec{Family: inst.Engine, Version: inst.Version},
		engine.TemplateConfig{LCTN: inst.LCTN, Version: inst.Version, BadMadeAt: prep.oldTemplate})
	if err != nil {
		return err
	}
	ilock, err := flock.Acquire(ctx, m.Layout.InstanceLockPath(inst.ID))
	if err != nil {
		return err
	}
	defer func() { _ = ilock.Release() }()
	_ = ilock.WriteHolderInfo(os.Getpid())
	dataDir := m.Layout.DataDir(inst.ID)
	if err := procinfo.ProbeDataDir(dataDir); err != nil {
		return err
	}
	if err := sandbox.RemoveAllWithRetry(dataDir); err != nil {
		return err
	}
	if _, err := m.cloneTemplate(ctx, tplDataDir, dataDir); err != nil {
		return err
	}
	// The first server may have been ready. The accounts that it made are gone.
	stored, err := sandbox.ReadInstance(m.Layout.InstanceJSONPath(inst.ID))
	if err != nil {
		return err
	}
	stored.Bootstrapped = false
	return sandbox.WriteInstance(m.Layout.InstanceJSONPath(inst.ID), stored)
}

// oldTemplate returns when the template was made if that was before since.
func oldTemplate(tplDataDir string, since time.Time) time.Time {
	if made := engine.TemplateMadeAt(tplDataDir); made.Before(since) {
		return made
	}
	return time.Time{}
}

// runFirst does for an ephemeral sandbox what startFirst does for a named one.
func (m *Manager) runFirst(ctx context.Context, inst sandbox.Instance, prep freshPrep, onReady func(sandbox.RuntimeState) error) error {
	ready := false
	var result error
	err := m.startFirst(ctx, inst, prep, func() error {
		err := m.Supervisor.RunEphemeral(ctx, inst, func(rt sandbox.RuntimeState) error {
			ready = true
			return onReady(rt)
		})
		if ready {
			result = err
			return nil
		}
		return err
	})
	if err != nil {
		return err
	}
	return result
}
