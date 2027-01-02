//go:build unix

package port

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func exclusiveControl(_, _ string, _ syscall.RawConn) error {
	return nil
}

// probeWildcardAvailable performs a bind-only (no listen) check on 0.0.0.0:<port>
// with SO_REUSEADDR=1. On macOS/BSD, binding 127.0.0.1:<port> with SO_REUSEADDR
// succeeds even when another listener already holds 0.0.0.0:<port>, whereas
// binding 0.0.0.0:<port> fails with EADDRINUSE against an active wildcard
// listener without triggering a firewall listen prompt or colliding with TIME_WAIT.
func probeWildcardAvailable(port int) bool {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_TCP)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(fd) }()

	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	sa := &unix.SockaddrInet4{
		Port: port,
		Addr: [4]byte{0, 0, 0, 0},
	}
	return unix.Bind(fd, sa) == nil
}
