//go:build unix

package cli

import (
	"os/exec"
	"syscall"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// childExitCode returns a non-negative shell-compatible exit status for a
// failed child process, mapping POSIX signal termination to 128 + signal
// instead of propagating -1.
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
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return sandbox.ExitRuntime
}
