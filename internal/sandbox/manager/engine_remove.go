package manager

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
)

// EngineRemoveOptions configures Manager.EngineRemove.
type EngineRemoveOptions struct {
	// PruneTemplates also removes the prepared data folders of the engine.
	PruneTemplates bool
	// Force removes the engine although sandboxes use it.
	Force bool
}

// EngineRemove removes the cached engines matching specStr and returns their names.
// It refuses when a sandbox uses one of them, because that could not be started
// again.
func (m *Manager) EngineRemove(ctx context.Context, specStr string, opts EngineRemoveOptions) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	spec, err := sandbox.ValidateEngineSpec(specStr)
	if err != nil {
		return nil, err
	}
	if !opts.Force {
		users, err := m.engineUsers(ctx, spec)
		if err != nil {
			return nil, err
		}
		if len(users) > 0 {
			return nil, sandbox.NewExitErrorWithHint(
				sandbox.ExitRuntime,
				fmt.Sprintf("engine %s is used by %s", spec.String(), strings.Join(users, ", ")),
				"remove these sandboxes first, or pass --force; they can start again after 'engine install'",
				nil,
			).Because(sandbox.ReasonBusy)
		}
	}
	return m.EngineManager.RemoveCached(ctx, spec, opts.PruneTemplates)
}

// engineUsers returns the names of the sandboxes that run or will start from a
// cached engine matching spec.
func (m *Manager) engineUsers(ctx context.Context, spec sandbox.EngineSpec) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(m.Layout.StateDir, "i"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "look for sandboxes that use the engine", err)
	}
	var users []string
	for _, de := range entries {
		inst, err := sandbox.LoadInstance(m.Layout, de.Name())
		if err != nil || inst.Engine != spec.Family || !engineVersionCompatible(inst.Version, spec.Version) || !m.startsFromCache(inst) {
			continue
		}
		if !inst.Ephemeral {
			users = append(users, inst.Name)
			continue
		}
		rt, err := m.Supervisor.Status(ctx, inst)
		if err != nil || rt.State == sandbox.StateRunning || !fileExists(m.Layout.RuntimeJSONPath(inst.ID)) {
			users = append(users, "a 'run' command")
		}
	}
	slices.Sort(users)
	return users, nil
}

func (m *Manager) startsFromCache(inst sandbox.Instance) bool {
	cache := filepath.Clean(m.Layout.EnginesDir())
	if dir := strings.TrimSpace(inst.EngineDir); dir != "" {
		return strings.HasPrefix(filepath.Clean(dir), cache+string(filepath.Separator))
	}
	return fileExists(filepath.Join(cache, engine.EngineCacheKey(inst.Engine, inst.Version, runtime.GOOS, runtime.GOARCH)))
}
