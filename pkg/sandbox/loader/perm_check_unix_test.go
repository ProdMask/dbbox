//go:build unix

package loader

import (
	"fmt"
	"os"
)

// verifyOwnerOnlyFilePermissions asserts on Unix that path is a regular file
// (not a symlink) with strict 0600 permissions.
func verifyOwnerOnlyFilePermissions(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("file %q must not be a symlink", path)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		return fmt.Errorf("file %q has mode %04o, want 0600", path, perm)
	}
	return nil
}
