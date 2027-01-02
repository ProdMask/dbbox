//go:build windows

package cli

import (
	"os/exec"

	"golang.org/x/sys/windows"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// childExitCode returns a non-negative exit status for a failed child process,
// clamping negative sentinel values to ExitRuntime (1). A program that Ctrl+C
// has ended gives 130 as in other shells.
func childExitCode(ee *exec.ExitError) int {
	if ee == nil {
		return sandbox.ExitOK
	}
	if ee.ProcessState == nil {
		return sandbox.ExitRuntime
	}
	code := ee.ExitCode()
	if uint32(code) == uint32(windows.STATUS_CONTROL_C_EXIT) {
		return 130
	}
	if code >= 0 {
		return code
	}
	return sandbox.ExitRuntime
}
