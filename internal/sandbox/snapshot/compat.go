package snapshot

import "github.com/ProdMask/dbbox/internal/sandbox"

// canUseData reports whether a server can open the files of a snapshot. A later
// patch version of the same series can. The files of another series would be
// converted for good, and a server may refuse those of a later patch.
func canUseData(server, snapshot string) bool {
	return sandbox.VersionSeries(server) == sandbox.VersionSeries(snapshot) && sandbox.CompareVersions(sandbox.PatchVersion(server), sandbox.PatchVersion(snapshot)) >= 0
}
