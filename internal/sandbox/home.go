package sandbox

import (
	"errors"
	"os"
	"path/filepath"
)

// CreateHome creates the state and the cache folder and keeps other users of the
// computer out: they could replace the server programs. Folders that exist stay
// as they are. A parent that is missing, too, is the home of dbbox.
//
// It does what it can. On a disk without permissions the first sandbox fails
// with the reason.
func CreateHome(layout Layout) {
	for _, dir := range []string{layout.StateDir, layout.CacheDir} {
		for _, dir := range []string{filepath.Dir(dir), dir} {
			if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
				_ = EnsureOwnerOnlyDir(dir)
			}
		}
	}
}
