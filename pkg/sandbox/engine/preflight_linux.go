//go:build linux

package engine

import (
	"os"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

func diagnosePlatformStartup(exitCode int, output, _ string) *sandbox.DiagnosedError {
	osReleaseBytes, _ := os.ReadFile("/etc/os-release")
	return DiagnoseLinuxOutput(exitCode, output, string(osReleaseBytes))
}
