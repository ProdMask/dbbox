package port

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/procinfo"
)

func TestProbeAvailableAgainstRealListeners(t *testing.T) {
	// Loopback listener must make ProbeAvailable return false.
	lnLoop, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 127.0.0.1:0 failed: %v", err)
	}
	loopPort := lnLoop.Addr().(*net.TCPAddr).Port
	if ProbeAvailable(loopPort) {
		_ = lnLoop.Close()
		t.Fatalf("ProbeAvailable(%d) returned true while 127.0.0.1 listener is open", loopPort)
	}
	_ = lnLoop.Close()

	if !ProbeAvailable(loopPort) {
		t.Fatalf("ProbeAvailable(%d) returned false after closing listener", loopPort)
	}

	// Wildcard 0.0.0.0 listener must also make ProbeAvailable return false
	// (specifically verifying SO_EXCLUSIVEADDRUSE on Windows).
	lnAny, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen 0.0.0.0:0 failed: %v", err)
	}
	defer func() { _ = lnAny.Close() }()
	anyPort := lnAny.Addr().(*net.TCPAddr).Port
	if ProbeAvailable(anyPort) {
		t.Fatalf("ProbeAvailable(%d) returned true while 0.0.0.0 listener is open", anyPort)
	}
}

func TestAllocatePreferredFallbackAndPinned(t *testing.T) {
	info, err := procinfo.Inspect(os.Getpid())
	if err != nil {
		t.Fatalf("Inspect(self) failed: %v", err)
	}

	// Occupy a real loopback port to test both pinned failure and preferred fallback.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer func() { _ = ln.Close() }()
	occupiedPort := ln.Addr().(*net.TCPAddr).Port

	reg := &sandbox.PortsRegistry{SchemaVersion: 1, Ports: map[int]sandbox.PortReservation{}}

	// Pinned occupied port must fail with ExitRuntime (1).
	_, err = Allocate(reg, AllocateRequest{
		InstanceID:        "instpin1",
		SupervisorPID:     info.PID,
		SupervisorStartNS: info.CreateTimeNS,
		PinnedPort:        occupiedPort,
	})
	if sandbox.ExitCode(err) != sandbox.ExitRuntime {
		t.Fatalf("pinned occupied port: want ExitRuntime (1), got code=%d err=%v", sandbox.ExitCode(err), err)
	}

	// Unpinned preferred occupied port must fall back to 23100-23999 with warning.
	res, err := Allocate(reg, AllocateRequest{
		InstanceID:        "instfb01",
		InstanceName:      "shop",
		SupervisorPID:     info.PID,
		SupervisorStartNS: info.CreateTimeNS,
		PreferredPort:     occupiedPort,
	})
	if err != nil {
		t.Fatalf("preferred fallback Allocate failed: %v", err)
	}
	if res.Port < RangeStart || res.Port > RangeEnd {
		t.Fatalf("fallback port %d outside [%d, %d]", res.Port, RangeStart, RangeEnd)
	}
	if res.FallbackWarning == "" {
		t.Fatalf("expected non-empty FallbackWarning on occupied preferred port")
	}
	if got, ok := reg.Ports[res.Port]; !ok || got.InstanceID != "instfb01" {
		t.Fatalf("expected reservation in reg.Ports[%d], got %+v (ok=%v)", res.Port, got, ok)
	}

	// Release only removes matching instanceID.
	Release(reg, res.Port, "other-id")
	if _, ok := reg.Ports[res.Port]; !ok {
		t.Fatalf("Release with wrong instanceID removed reservation")
	}
	Release(reg, res.Port, "instfb01")
	if _, ok := reg.Ports[res.Port]; ok {
		t.Fatalf("Release with matching instanceID did not remove reservation")
	}

	// Preserving an available preferred port succeeds with no fallback warning.
	prefPort := res.Port
	res2, err := Allocate(reg, AllocateRequest{
		InstanceID:        "instpref",
		SupervisorPID:     info.PID,
		SupervisorStartNS: info.CreateTimeNS,
		PreferredPort:     prefPort,
	})
	if err != nil {
		t.Fatalf("preferred preserve Allocate failed: %v", err)
	}
	if res2.Port != prefPort {
		t.Fatalf("expected preserved port %d, got %d", prefPort, res2.Port)
	}
	if res2.FallbackWarning != "" {
		t.Fatalf("unexpected FallbackWarning when preferred port was free: %q", res2.FallbackWarning)
	}
}

func TestPruneDeadReservationsAndRangeBounds(t *testing.T) {
	info, err := procinfo.Inspect(os.Getpid())
	if err != nil {
		t.Fatalf("Inspect(self) failed: %v", err)
	}

	reg := &sandbox.PortsRegistry{
		SchemaVersion: 1,
		Ports: map[int]sandbox.PortReservation{
			RangeStart: {
				Port:              RangeStart,
				InstanceID:        "dead0001",
				SupervisorPID:     info.PID,
				SupervisorStartNS: info.CreateTimeNS - int64(60*time.Second), // mismatched create time => dead/reused
				DBPID:             99999991,
				DBCreateTimeNS:    12345,
			},
			RangeStart + 1: {
				Port:              RangeStart + 1,
				InstanceID:        "live0001",
				SupervisorPID:     info.PID,
				SupervisorStartNS: info.CreateTimeNS,
			},
			RangeStart + 2: {
				Port:           RangeStart + 2,
				InstanceID:     "live0002",
				SupervisorPID:  99999992,
				DBPID:          info.PID,
				DBCreateTimeNS: info.CreateTimeNS, // DB alive keeps reservation alive
			},
		},
	}

	// Use deterministic probe returning true for everything to verify exact bounds and pruning.
	res, err := allocateWithProbe(reg, AllocateRequest{
		InstanceID:        "new00001",
		SupervisorPID:     info.PID,
		SupervisorStartNS: info.CreateTimeNS,
	}, func(int) bool { return true })
	if err != nil {
		t.Fatalf("allocateWithProbe failed: %v", err)
	}
	if res.PrunedCount != 1 {
		t.Fatalf("PrunedCount = %d, want 1", res.PrunedCount)
	}
	if res.Port != RangeStart {
		t.Fatalf("expected reclaimed RangeStart (%d), got %d", RangeStart, res.Port)
	}
	if _, ok := reg.Ports[RangeStart+1]; !ok {
		t.Fatalf("live supervisor reservation was wrongly pruned")
	}
	if _, ok := reg.Ports[RangeStart+2]; !ok {
		t.Fatalf("live DB reservation was wrongly pruned")
	}

	// Exhausting entire range 23100-23999 must return ExitRuntime (1).
	_, err = allocateWithProbe(reg, AllocateRequest{
		InstanceID:        "exhaust1",
		SupervisorPID:     info.PID,
		SupervisorStartNS: info.CreateTimeNS,
	}, func(int) bool { return false })
	if sandbox.ExitCode(err) != sandbox.ExitRuntime {
		t.Fatalf("exhausted range: want ExitRuntime (1), got code=%d err=%v", sandbox.ExitCode(err), err)
	}
}

func TestIsBindConflictErrorCorpus(t *testing.T) {
	cases := []struct {
		name string
		log  string
		want bool
	}{
		{"mysql_unix", "2026-12-26T12:00:00.000000Z 0 [ERROR] [MY-010262] [Server] Can't start server: Bind on TCP/IP port: Address already in use", true},
		{"mysql_port_only", "[ERROR] Bind on TCP/IP port. Got error: 98: Address already in use", true},
		{"mariadb_windows_10048", "[ERROR] Can't start server: Bind on TCP/IP port. Got error: 10048: No error", true},
		{"wsaeaddrinuse", "listen tcp 127.0.0.1:23100: bind: WSAEADDRINUSE", true},
		{"windows_format_msg", "Only one usage of each socket address (protocol/network address/port) is normally permitted.", true},
		{"unrelated_innodb_error", "InnoDB: Operating system error number 32 in a file operation.", false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsBindConflictError(tc.log); got != tc.want {
				t.Fatalf("IsBindConflictError(%q) = %v, want %v", tc.log, got, tc.want)
			}
		})
	}
}
