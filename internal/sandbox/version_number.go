package sandbox

import (
	"strconv"
	"strings"
)

// VersionSeries returns the series of a server version: "8.4" for "8.4.13".
func VersionSeries(version string) string {
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return version
	}
	return parts[0] + "." + parts[1]
}

// PatchVersion returns the first three numbers of a server version, which is what
// the server reports about itself. MySQL gives security updates a fourth number
// (8.4.13.1). The data files of all updates of a patch version are the same.
func PatchVersion(version string) string {
	parts := strings.Split(version, ".")
	return strings.Join(parts[:min(len(parts), 3)], ".")
}

// VersionMatches reports whether version is what was asked for: any version of a
// series (8.4), otherwise exactly this one. 8.4.13 and 8.4.13.1 are two versions.
func VersionMatches(version, requested string) bool {
	if requested == "" || version == requested {
		return true
	}
	return strings.Count(requested, ".") == 1 && strings.HasPrefix(version, requested+".")
}

// CompareVersions returns -1, 0 or 1 when a is older than, equal to or newer than b.
func CompareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var na, nb int
		if i < len(pa) {
			na, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			nb, _ = strconv.Atoi(pb[i])
		}
		if na != nb {
			if na < nb {
				return -1
			}
			return 1
		}
	}
	return 0
}
