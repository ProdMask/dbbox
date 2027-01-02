//go:build windows

package port

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
)

// soExclusiveAddrUse matches Winsock2 SO_EXCLUSIVEADDRUSE ((int)(~SO_REUSEADDR)).
const soExclusiveAddrUse = ^windows.SO_REUSEADDR

func exclusiveControl(_, _ string, c syscall.RawConn) error {
	var sockErr error
	ctrlErr := c.Control(func(fd uintptr) {
		sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, soExclusiveAddrUse, 1)
	})
	if ctrlErr != nil {
		return fmt.Errorf("port: socket control failed: %w", ctrlErr)
	}
	if sockErr != nil {
		return fmt.Errorf("port: setsockopt SO_EXCLUSIVEADDRUSE failed: %w", sockErr)
	}
	return nil
}

// probeWildcardAvailable performs a bind-only (no listen) check on 0.0.0.0:<port>
// with SO_EXCLUSIVEADDRUSE=1. Under Winsock2 rules, a specific 127.0.0.1 bind
// succeeds even when another same-user socket listens on 0.0.0.0:<port> without
// SO_EXCLUSIVEADDRUSE, whereas binding 0.0.0.0 with SO_EXCLUSIVEADDRUSE fails
// against both 0.0.0.0 and 127.0.0.1 listeners (with or without SO_REUSEADDR)
// without triggering an inbound firewall listen prompt. Neither bind fails when
// a listener on [::] takes IPv4 connections, too. The table of listeners has it.
func probeWildcardAvailable(port int) bool {
	if pid, err := procinfo.ListenerPID(port); err == nil && pid > 0 {
		return false
	}
	fd, err := windows.Socket(windows.AF_INET, windows.SOCK_STREAM, windows.IPPROTO_TCP)
	if err != nil {
		return false
	}
	defer func() { _ = windows.Closesocket(fd) }()

	if err := windows.SetsockoptInt(fd, windows.SOL_SOCKET, soExclusiveAddrUse, 1); err != nil {
		return false
	}
	sa := &windows.SockaddrInet4{
		Port: port,
		Addr: [4]byte{0, 0, 0, 0},
	}
	return windows.Bind(fd, sa) == nil
}
