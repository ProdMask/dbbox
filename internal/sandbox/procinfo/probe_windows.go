//go:build windows

package procinfo

import (
	"errors"
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// ProbeDataDir returns nil when no server uses dataDir. A server keeps ibdata1
// open as long as it runs. Every error except a missing file means "in use".
func ProbeDataDir(dataDir string) error {
	path := filepath.Join(dataDir, "ibdata1")
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("invalid path %q", path), err)
	}
	err = sandbox.RetryWhileInUse(func() error {
		// Share mode 0 fails while anyone else has the file open.
		h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err == nil {
			_ = windows.CloseHandle(h)
		}
		return err
	})
	if err == nil || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return nil
	}
	return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("%q is in use by another process", path), err)
}
