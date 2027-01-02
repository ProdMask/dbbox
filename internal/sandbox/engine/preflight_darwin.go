//go:build darwin

package engine

import (
	"golang.org/x/sys/unix"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func diagnosePlatformStartup(exitCode int, output, binPath string) *sandbox.DiagnosedError {
	hasQuarantine := false
	if binPath != "" {
		hasQuarantine = pathHasDarwinQuarantine(binPath) || pathHasDarwinQuarantine(basedirFromBinaryPath(binPath))
	}
	return DiagnoseDarwinOutput(exitCode, output, binPath, hasQuarantine)
}

func pathHasDarwinQuarantine(path string) bool {
	if path == "" {
		return false
	}
	sz, err := unix.Getxattr(path, "com.apple.quarantine", nil)
	return err == nil && sz > 0
}
