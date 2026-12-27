//go:build unix

package port

import "syscall"

func exclusiveControl(_, _ string, _ syscall.RawConn) error {
	return nil
}

func probeWildcardAvailable(_ int) bool {
	return true
}
