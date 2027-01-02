package engine

import (
	"context"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// FindNewerPatch looks on this computer for a later patch version of the same
// series: first in the engine cache, then for an installed server.
func (m *Manager) FindNewerPatch(ctx context.Context, driver Driver, spec sandbox.EngineSpec) (ResolvedEngine, bool) {
	local := *m
	local.Offline, local.Progress = true, nil
	series := sandbox.EngineSpec{Family: spec.Family, Version: seriesOfVersion(spec.Version)}
	newer := func(found ResolvedEngine) bool {
		return seriesOfVersion(found.Spec.Version) == series.Version && compareSemver(found.Spec.Version, spec.Version) > 0
	}

	found, ok, err := local.resolveFromCache(ctx, series, driver, m.effectiveGOOS(), m.effectiveGOARCH())
	if err == nil && ok && newer(found) {
		return found, true
	}
	dir, ok := local.detectSystem(driver, series)
	if !ok {
		return ResolvedEngine{}, false
	}
	found, err = local.resolveFromSystemDir(ctx, series, driver, dir, m.effectiveGOOS())
	return found, err == nil && newer(found)
}

// HowToInstall says how a user gets a server of the series of spec on this
// platform.
func (m *Manager) HowToInstall(spec sandbox.EngineSpec) string {
	series := sandbox.EngineSpec{Family: spec.Family, Version: seriesOfVersion(spec.Version)}
	entry, err := m.resolveManifestEntry(series, m.effectiveGOOS(), m.effectiveGOARCH())
	if err == nil && entry.SystemOnly {
		return entry.Remediation
	}
	return "install it with 'engine install " + series.String() + "' or pass --engine-dir <path>"
}
