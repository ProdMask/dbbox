package port

import (
	"net"
	"os"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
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

	layout := sandbox.Layout{StateDir: t.TempDir()}
	reg := &sandbox.PortsRegistry{SchemaVersion: 1, Ports: map[int]sandbox.PortReservation{}}

	// Pinned occupied port must fail with ExitRuntime (1).
	_, err = Allocate(reg, layout, AllocateRequest{
		InstanceID:        "instpin1",
		SupervisorPID:     info.PID,
		SupervisorStartID: info.StartID,
		PinnedPort:        occupiedPort,
	})
	if sandbox.ExitCode(err) != sandbox.ExitRuntime {
		t.Fatalf("pinned occupied port: want ExitRuntime (1), got code=%d err=%v", sandbox.ExitCode(err), err)
	}
	if got := sandbox.ReasonOf(err); got != sandbox.ReasonPortInUse {
		t.Errorf("pinned occupied port: reason %q", got)
	}

	// Unpinned preferred occupied port must fall back to 23100-23999 with warning.
	res, err := Allocate(reg, layout, AllocateRequest{
		InstanceID:        "instfb01",
		InstanceName:      "shop",
		SupervisorPID:     info.PID,
		SupervisorStartID: info.StartID,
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
	res2, err := Allocate(reg, layout, AllocateRequest{
		InstanceID:        "instpref",
		SupervisorPID:     info.PID,
		SupervisorStartID: info.StartID,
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

	layout := sandbox.Layout{StateDir: t.TempDir()}
	reg := &sandbox.PortsRegistry{
		SchemaVersion: 1,
		Ports: map[int]sandbox.PortReservation{
			RangeStart: {
				Port:              RangeStart,
				InstanceID:        "dead0001",
				SupervisorPID:     info.PID,
				SupervisorStartID: info.StartID + "0", // another process has the PID now
				DBPID:             99999991,
				DBStartID:         "12345",
			},
			RangeStart + 1: {
				Port:              RangeStart + 1,
				InstanceID:        "live0001",
				SupervisorPID:     info.PID,
				SupervisorStartID: info.StartID,
			},
			RangeStart + 2: {
				Port:          RangeStart + 2,
				InstanceID:    "live0002",
				SupervisorPID: 99999992,
				DBPID:         info.PID,
				DBStartID:     info.StartID, // DB alive keeps reservation alive
			},
			RangeStart + 3: {
				Port:       RangeStart + 3,
				InstanceID: "unsure01",
				DBPID:      info.PID, // no start id, and no server uses the data folder
			},
		},
	}

	// Use deterministic probe returning true for everything to verify exact bounds and pruning.
	res, err := allocateWithProbe(reg, layout, AllocateRequest{
		InstanceID:        "new00001",
		SupervisorPID:     info.PID,
		SupervisorStartID: info.StartID,
	}, func(int) bool { return true })
	if err != nil {
		t.Fatalf("allocateWithProbe failed: %v", err)
	}
	if res.PrunedCount != 2 {
		t.Fatalf("PrunedCount = %d, want 2", res.PrunedCount)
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
	_, err = allocateWithProbe(reg, layout, AllocateRequest{
		InstanceID:        "exhaust1",
		SupervisorPID:     info.PID,
		SupervisorStartID: info.StartID,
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

// Several commands can start the same sandbox at once. Its port is not taken by
// another program then.
func TestAllocateBorrowsThePortOfTheSameSandbox(t *testing.T) {
	self, err := procinfo.Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	const other = 4242 // another supervisor than the living one in the registry
	for name, tc := range map[string]struct {
		reserved map[int]string // port to instance
		dead     bool
		req      AllocateRequest
		want     int
		borrowed bool
	}{
		"automatic":                     {map[int]string{23107: "shop0001"}, false, AllocateRequest{}, 23107, true},
		"the last port":                 {map[int]string{23107: "shop0001"}, false, AllocateRequest{PreferredPort: 23107}, 23107, true},
		"it runs on another port":       {map[int]string{23107: "shop0001"}, false, AllocateRequest{PreferredPort: 23105}, 23107, true},
		"pinned to it":                  {map[int]string{3307: "shop0001"}, false, AllocateRequest{PinnedPort: 3307}, 3307, true},
		"pinned to another":             {map[int]string{23107: "shop0001"}, false, AllocateRequest{PinnedPort: 3307}, 3307, false},
		"pinned, two other supervisors": {map[int]string{3307: "shop0001", 23107: "shop0001"}, false, AllocateRequest{PinnedPort: 3307}, 3307, true},
		"two, one is the last":          {map[int]string{23105: "shop0001", 23107: "shop0001"}, false, AllocateRequest{PreferredPort: 23107}, 23107, true},
		"another sandbox":               {map[int]string{23100: "blog0001"}, false, AllocateRequest{PreferredPort: 23100}, 23101, false},
		"the other supervisor is dead":  {map[int]string{23107: "shop0001"}, true, AllocateRequest{}, 23100, false},
	} {
		reg := &sandbox.PortsRegistry{Ports: map[int]sandbox.PortReservation{}}
		for p, id := range tc.reserved {
			reg.Ports[p] = sandbox.PortReservation{Port: p, InstanceID: id, SupervisorPID: self.PID, SupervisorStartID: self.StartID}
			if tc.dead {
				reg.Ports[p] = sandbox.PortReservation{Port: p, InstanceID: id, SupervisorPID: self.PID, SupervisorStartID: "gone"}
			}
		}
		tc.req.InstanceID, tc.req.SupervisorPID, tc.req.SupervisorStartID = "shop0001", other, "x"
		probed := map[int]bool{}
		res, err := allocateWithProbe(reg, sandbox.Layout{StateDir: t.TempDir()}, tc.req, func(p int) bool { probed[p] = true; return true })
		if err != nil || res.Port != tc.want || (res.BorrowedFrom == self.PID) != tc.borrowed || (res.BorrowedFrom == 0) == tc.borrowed {
			t.Errorf("%s: %+v, %v, want port %d, borrowed %t", name, res, err, tc.want, tc.borrowed)
			continue
		}
		owner := other
		if tc.borrowed {
			owner = self.PID
		}
		if reg.Ports[res.Port].SupervisorPID != owner || probed[res.Port] == tc.borrowed {
			t.Errorf("%s: port %d is registered for %+v, probed %t", name, res.Port, reg.Ports[res.Port], probed[res.Port])
		}
	}
}

// A new sandbox takes the port of a stopped one only when no other is free.
func TestAllocateAvoidsPorts(t *testing.T) {
	const last = RangeEnd - RangeStart
	for name, tc := range map[string]struct {
		req    AllocateRequest
		avoid  []int
		free   func(p int) bool
		want   int
		called int
	}{
		"automatic":              {AllocateRequest{}, []int{RangeStart, RangeStart + 1}, func(int) bool { return true }, RangeStart + 2, 1},
		"from a later place":     {AllocateRequest{First: RangeStart + 7}, []int{RangeStart + 7}, func(int) bool { return true }, RangeStart + 8, 1},
		"from the last place":    {AllocateRequest{First: RangeStart + last}, []int{RangeStart + last}, func(int) bool { return true }, RangeStart, 1},
		"all others are taken":   {AllocateRequest{First: RangeStart + 7}, []int{RangeStart + 6}, func(p int) bool { return p == RangeStart+6 }, RangeStart + 6, 1},
		"substitute":             {AllocateRequest{PreferredPort: 3307}, []int{RangeStart}, func(p int) bool { return p != 3307 }, RangeStart + 1, 1},
		"nothing else is free":   {AllocateRequest{}, []int{RangeStart + 3, RangeStart + last}, func(p int) bool { return p == RangeStart+last }, RangeStart + last, 1},
		"the preferred one":      {AllocateRequest{PreferredPort: RangeStart}, []int{RangeStart}, func(int) bool { return true }, RangeStart, 0},
		"a fixed one":            {AllocateRequest{PinnedPort: RangeStart}, []int{RangeStart}, func(int) bool { return true }, RangeStart, 0},
		"nothing is free at all": {AllocateRequest{}, []int{RangeStart}, func(int) bool { return false }, 0, 1},
	} {
		called := 0
		tc.req.InstanceID = "new00001"
		tc.req.Avoid = func() map[int]bool {
			called++
			ports := map[int]bool{}
			for _, p := range tc.avoid {
				ports[p] = true
			}
			return ports
		}
		res, err := allocateWithProbe(&sandbox.PortsRegistry{}, sandbox.Layout{StateDir: t.TempDir()}, tc.req, tc.free)
		if res.Port != tc.want || (err != nil) != (tc.want == 0) || called != tc.called {
			t.Errorf("%s: port %d, %v, Avoid called %d times, want port %d and %d", name, res.Port, err, called, tc.want, tc.called)
		}
	}
}
