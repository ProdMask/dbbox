package manager

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
)

// versionForStart returns the version of the server that the next start of inst
// uses. It differs from inst.Version when only a later patch of the series is
// there any more, for example after an upgrade of the system. A server of another
// series is an error: it would convert the data, and there is no way back. named is the
// engine that the user has given, if any. A version in it is not exchanged for a later one.
func (m *Manager) versionForStart(ctx context.Context, inst sandbox.Instance, named string) (string, error) {
	concrete, ok := m.EngineManager.(*engine.Manager)
	if !ok || concrete == nil || m.Hooks == nil {
		return inst.Version, nil
	}
	if dir := strings.TrimSpace(inst.EngineDir); dir != "" {
		given, err := m.resolveEngine(ctx, sandbox.EngineSpec{Family: inst.Engine, Version: inst.Version}, dir, true)
		if err != nil {
			return "", err
		}
		if err := checkSameSeries(inst, given); err != nil || named == "" {
			return given.Spec.Version, err
		}
		requested, err := sandbox.ValidateEngineSpec(named)
		if err != nil {
			return "", err
		}
		return given.Spec.Version, checkGivenEngine(requested, given)
	}
	_, missing := m.Hooks.resolveBaseDir(inst)
	if missing == nil {
		return inst.Version, nil
	}
	driver, err := m.driverFor(inst.Engine)
	if err != nil {
		return "", err
	}
	found, ok := concrete.FindNewerPatch(ctx, driver, sandbox.EngineSpec{Family: inst.Engine, Version: inst.Version})
	if !ok {
		return "", missing
	}
	if requested, err := sandbox.ValidateEngineSpec(named); named != "" && err == nil && !engineVersionCompatible(found.Spec.Version, requested.Version) {
		return "", sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("the server of sandbox %q, %s %s, is not on this computer any more", inst.Name, inst.Engine, inst.Version),
			fmt.Sprintf("the later version %s is here: it is used when --engine is left out, or is %s@%s", found.Spec.Version, inst.Engine, sandbox.VersionSeries(inst.Version)),
			nil,
		).Because(sandbox.ReasonEngineNotFound)
	}
	return found.Spec.Version, nil
}

// checkSameSeries refuses to start a sandbox with the server in given when that
// is of another series.
func checkSameSeries(inst sandbox.Instance, given engine.ResolvedEngine) error {
	series := sandbox.VersionSeries(inst.Version)
	if sandbox.VersionSeries(given.Spec.Version) == series {
		return nil
	}
	return sandbox.NewExitErrorWithHint(
		sandbox.ExitUsage,
		fmt.Sprintf("the server in %q is %s, but sandbox %q was made with %s@%s and its data would be converted for good", given.BaseDir, given.Spec.String(), inst.Name, inst.Engine, inst.Version),
		fmt.Sprintf("pass --engine-dir with a %s %s server, or --recreate to make the sandbox new and empty", inst.Engine, series),
		nil,
	)
}

const engineDirVariable = "DBBOX_ENGINE_DIR"

// engineForNew finds the server of a new sandbox. given tells that it is in a folder
// that the user has named. The folder in DBBOX_ENGINE_DIR is for all sandboxes: when
// one asks for an engine that is not there, it gets that engine from elsewhere.
func (m *Manager) engineForNew(ctx context.Context, spec sandbox.EngineSpec, opts UpOptions) (resolved engine.ResolvedEngine, given bool, err error) {
	dir := firstNonEmpty(opts.EngineDir, opts.DefaultEngineDir)
	resolved, err = m.resolveEngine(ctx, spec, dir, opts.Offline)
	if err == nil {
		err = checkGivenEngine(spec, resolved)
	}
	if err == nil || dir == "" || strings.TrimSpace(opts.EngineDir) != "" {
		return resolved, dir != "", err
	}
	named := nameVariable(err)
	if opts.Engine == "" || ctx.Err() != nil {
		return resolved, true, named
	}
	named.Hint = ""
	m.warn(named.Error() + "; going on without it")
	resolved, err = m.resolveEngine(ctx, spec, "", opts.Offline)
	return resolved, false, err
}

// nameVariable turns an error about --engine-dir into one about the variable that the
// folder comes from.
func nameVariable(err error) *sandbox.ExitError {
	out := sandbox.ExitError{Code: sandbox.ExitRuntime, Err: err}
	if ee, ok := err.(*sandbox.ExitError); ok {
		out = *ee
	}
	out.Msg = strings.ReplaceAll(out.Msg, "--engine-dir", engineDirVariable)
	out.Hint = strings.ReplaceAll(out.Hint, "--engine-dir", engineDirVariable)
	if !strings.Contains(out.Msg, engineDirVariable) {
		out.Msg = strings.TrimSuffix(engineDirVariable+": "+out.Msg, ": ")
	}
	return &out
}

// checkGivenEngine refuses a new sandbox when the server in the given folder is
// not the requested one.
func checkGivenEngine(requested sandbox.EngineSpec, given engine.ResolvedEngine) error {
	if given.Source != "override" || givenServerFits(given.Spec.Version, requested.Version) {
		return nil
	}
	hint := "only mysql 8.0 and 8.4 and mariadb 10.11 and 11.8 can be used; pass --engine-dir with one of them"
	series := sandbox.EngineSpec{Family: given.Spec.Family, Version: sandbox.VersionSeries(given.Spec.Version)}
	if _, err := sandbox.ValidateEngineSpec(series.String()); err == nil {
		hint = fmt.Sprintf("pass --engine %s to use it, or --engine-dir with a %s server", series.String(), requested.String())
	}
	return sandbox.NewExitErrorWithHint(
		sandbox.ExitUsage,
		fmt.Sprintf("the server in %q is %s, not %s", given.BaseDir, given.Spec.String(), requested.String()),
		hint,
		nil,
	)
}

// givenServerFits reports whether a server in a folder that the user has named can be
// the requested one. A server tells only three numbers of its version, also when it is
// an update with a fourth one.
func givenServerFits(version, requested string) bool {
	return engineVersionCompatible(version, requested) || version == sandbox.PatchVersion(requested)
}

func versionChanged(inst sandbox.Instance, version string) string {
	return fmt.Sprintf("sandbox %q now runs with %s %s, before with %s", inst.Name, inst.Engine, version, inst.Version)
}

// restart starts a sandbox again after a snapshot command, which has stopped it.
func (m *Manager) restart(ctx context.Context, inst sandbox.Instance, preferredPort int) (sandbox.RuntimeState, error) {
	version, err := m.versionForStart(ctx, inst, "")
	if err != nil {
		return sandbox.RuntimeState{}, err
	}
	if version != inst.Version {
		if err := m.storeVersion(ctx, inst.ID, version); err != nil {
			return sandbox.RuntimeState{}, err
		}
		m.warn(versionChanged(inst, version))
		inst.Version = version
	}
	rt, err := m.Supervisor.StartDetached(ctx, inst, preferredPort)
	if err == nil && rt.PortFallbackWarning != "" {
		m.warn(rt.PortFallbackWarning)
	}
	return rt, err
}

func (m *Manager) storeVersion(ctx context.Context, id, version string) error {
	ilock, err := flock.Acquire(ctx, m.Layout.InstanceLockPath(id))
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "acquire sandbox lock to store the server version", err)
	}
	defer func() { _ = ilock.Release() }()
	_ = ilock.WriteHolderInfo(os.Getpid())
	inst, err := sandbox.ReadInstance(m.Layout.InstanceJSONPath(id))
	if err != nil {
		return err
	}
	inst.Version, inst.UpdatedAt = version, m.now()
	return sandbox.WriteInstance(m.Layout.InstanceJSONPath(id), inst)
}
