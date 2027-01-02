package engine

import "strings"

// Unpacked reports whether dir is a completely unpacked engine.
func Unpacked(dir string) bool {
	_, ok := readMarker(dir)
	return ok
}

// KeyOfArchive returns the cache key of the engine whose archive has this
// checksum. An installation of it holds the lock with this key.
func (m *Manifest) KeyOfArchive(sha256 string) (key string, ok bool) {
	for _, series := range m.Engines {
		for platform, entry := range series.Platforms {
			goos, goarch, _ := strings.Cut(platform, "/")
			if entry.SHA256 != "" && strings.EqualFold(entry.SHA256, sha256) {
				return EngineCacheKey(series.Family, firstNonEmpty(entry.Version, series.DefaultVersion), goos, goarch), true
			}
		}
	}
	return "", false
}
