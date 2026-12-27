//go:build windows

package engine

import "github.com/ProdMask/dbbox/pkg/sandbox"

func diagnosePlatformStartup(exitCode int, output, _ string) *sandbox.DiagnosedError {
	return DiagnoseWindowsExit(exitCode, output)
}
