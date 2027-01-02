//go:build windows

package cli

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// openRegularLogNoFollow opens logPath with FILE_FLAG_OPEN_REPARSE_POINT so
// Windows never traverses a symlink or junction, then verifies on the open
// handle that it is a regular disk file (not a reparse point, directory, or
// named pipe/device).
func openRegularLogNoFollow(logPath string) (*os.File, os.FileInfo, error) {
	p16, err := windows.UTF16PtrFromString(logPath)
	if err != nil {
		return nil, nil, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid log file path %q", logPath), err)
	}

	const shareMode = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	const flagsAndAttrs = windows.FILE_ATTRIBUTE_NORMAL | windows.FILE_FLAG_OPEN_REPARSE_POINT | windows.FILE_FLAG_BACKUP_SEMANTICS

	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ,
		shareMode,
		nil,
		windows.OPEN_EXISTING,
		flagsAndAttrs,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, nil, &os.PathError{Op: "open", Path: logPath, Err: os.ErrNotExist}
		}
		return nil, nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("open log file %q", logPath), err)
	}

	fileType, err := windows.GetFileType(h)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("query log file type %q", logPath), err)
	}
	if fileType != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return nil, nil, sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("refusing to read log %q: not a regular disk file", logPath),
			nil,
		)
	}

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("inspect log file handle %q", logPath), err)
	}
	if (info.FileAttributes & windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		_ = windows.CloseHandle(h)
		return nil, nil, sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("refusing to read log %q: symlink or reparse point not allowed", logPath),
			nil,
		)
	}
	if (info.FileAttributes & windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(h)
		return nil, nil, sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("refusing to read log %q: path is a directory", logPath),
			nil,
		)
	}

	f := os.NewFile(uintptr(h), logPath)
	if f == nil {
		_ = windows.CloseHandle(h)
		return nil, nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("wrap log file handle %q", logPath), nil)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("stat log file %q", logPath), err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("refusing to read log %q: not a regular file", logPath),
			nil,
		)
	}
	return f, fi, nil
}
