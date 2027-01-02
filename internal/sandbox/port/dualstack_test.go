package port

import (
	"net"
	"testing"
)

// Node, Java, Go and a mysqld with bind-address=* listen on [::] and take IPv4
// connections there, too.
func TestProbeAvailable_SeesListenersOnAllAddresses(t *testing.T) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	p := ln.Addr().(*net.TCPAddr).Port
	if ProbeAvailable(p) {
		t.Fatalf("port %d is free although %s listens there", p, ln.Addr())
	}
	_ = ln.Close()
	if !ProbeAvailable(p) {
		t.Fatalf("port %d is still taken after the listener was closed", p)
	}
}
