//go:build windows

package cli

import (
	"os/exec"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

// childExitCode returns a non-negative exit status for a failed child process,
// clamping negative sentinel values to ExitRuntime (1).
func childExitCode(ee *exec.ExitError) int {
	if ee == nil {
		return sandbox.ExitOK
	}
	if ee.ProcessState == nil {
		return sandbox.ExitRuntime
	}
	if code := ee.ExitCode(); code >= 0 {
		return code
	}
	return sandbox.ExitRuntime
}
