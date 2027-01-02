// Package port manages local TCP port allocation in the dedicated 23100-23999
// range (safely below Linux 32768-60999 and Windows/macOS 49152-65535 ephemeral
// ranges and clear of default 3306/3307), dead-PID reservation pruning,
// SO_EXCLUSIVEADDRUSE probing on Windows, and daemon bind-conflict detection.
package port

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
)

const (
	// RangeStart is the inclusive lower bound of the dedicated sandbox port pool.
	RangeStart = 23100
	// RangeEnd is the inclusive upper bound of the dedicated sandbox port pool.
	RangeEnd = 23999
)

// AllocateRequest configures a port allocation against PortsRegistry.
type AllocateRequest struct {
	InstanceID        string
	InstanceName      string
	SupervisorPID     int
	SupervisorStartID string
	DBPID             int
	DBStartID         string
	// PinnedPort enforces a specific port (from explicit --port); failure
	// returns *sandbox.ExitError with sandbox.ExitRuntime (1).
	PinnedPort int
	// PreferredPort requests preserving a prior port on restart/snapshot;
	// if unavailable and unpinned, Allocate falls back to RangeStart..RangeEnd
	// and populates AllocateResult.FallbackWarning.
	PreferredPort int
	// First is where the search in the range begins, by default RangeStart.
	First int
	// Exclude skips candidate ports already attempted during bind-conflict retries.
	Exclude []int
	// Avoid returns ports that are only taken when no other port of the range is free.
	// It is called once at most, when a port has to be chosen from the range.
	Avoid func() map[int]bool
}

// AllocateResult describes an allocated port reservation.
type AllocateResult struct {
	Port int
	// BorrowedFrom is the process ID of another living supervisor of the same sandbox
	// that has reserved Port. The port was neither probed nor reserved for the caller
	// then: that supervisor has started the server on it, is about to do so, or ends.
	BorrowedFrom    int
	FallbackWarning string
	PrunedCount     int
}

// ProbeAvailable checks whether 127.0.0.1:<port> can be bound exclusively on
// the local host. Both loopback and wildcard (bind-only, no listen) checks are
// performed (with SO_EXCLUSIVEADDRUSE on Windows and SO_REUSEADDR on Unix) so
// 0.0.0.0:<port> listeners are never misread as free on Windows or macOS.
func ProbeAvailable(port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	lc := net.ListenConfig{
		Control: exclusiveControl,
	}
	ln, err := lc.Listen(context.Background(), "tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return probeWildcardAvailable(port)
}

// PruneDeadReservations removes every reservation from reg whose supervisor
// and server are both dead (see procinfo.Running). layout has the data folders
// of the instances. Returns the number of removed entries.
func PruneDeadReservations(reg *sandbox.PortsRegistry, layout sandbox.Layout) int {
	if reg == nil || len(reg.Ports) == 0 {
		return 0
	}
	pruned := 0
	for p, res := range reg.Ports {
		dataDir := layout.DataDir(res.InstanceID)
		if !procinfo.Running(res.SupervisorPID, res.SupervisorStartID, dataDir) && !procinfo.Running(res.DBPID, res.DBStartID, dataDir) {
			delete(reg.Ports, p)
			pruned++
		}
	}
	return pruned
}

// Allocate prunes dead reservations, selects an available port according to
// req (pinned, preferred with fallback, or automatic in RangeStart..RangeEnd),
// and records the resulting PortReservation in reg.Ports.
// It records nothing when another supervisor of the same sandbox has a port, see
// AllocateResult.BorrowedFrom.
func Allocate(reg *sandbox.PortsRegistry, layout sandbox.Layout, req AllocateRequest) (AllocateResult, error) {
	return allocateWithProbe(reg, layout, req, ProbeAvailable)
}

func allocateWithProbe(reg *sandbox.PortsRegistry, layout sandbox.Layout, req AllocateRequest, probe func(int) bool) (AllocateResult, error) {
	if reg == nil {
		return AllocateResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "port registry is nil", nil)
	}
	if reg.SchemaVersion == 0 {
		reg.SchemaVersion = sandbox.StateSchemaVersion
	}
	if reg.Ports == nil {
		reg.Ports = make(map[int]sandbox.PortReservation)
	}
	if req.PinnedPort < 0 || req.PreferredPort < 0 {
		return AllocateResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "requested port must be non-negative", nil)
	}

	pruned := PruneDeadReservations(reg, layout)

	excluded := make(map[int]struct{}, len(req.Exclude))
	for _, p := range req.Exclude {
		excluded[p] = struct{}{}
	}

	// Two commands can start the same sandbox at once.
	heldByTwin := func(p int) bool {
		res, ok := reg.Ports[p]
		return ok && req.InstanceID != "" && res.InstanceID == req.InstanceID &&
			res.SupervisorPID > 0 && req.SupervisorPID > 0 && res.SupervisorPID != req.SupervisorPID &&
			procinfo.Running(res.SupervisorPID, res.SupervisorStartID, layout.DataDir(res.InstanceID))
	}
	twinPort := 0
	if req.PinnedPort > 0 {
		if heldByTwin(req.PinnedPort) {
			twinPort = req.PinnedPort
		}
	} else if heldByTwin(req.PreferredPort) {
		twinPort = req.PreferredPort
	} else {
		for p := range reg.Ports {
			if heldByTwin(p) && (twinPort == 0 || p < twinPort) {
				twinPort = p
			}
		}
	}
	if twinPort > 0 {
		return AllocateResult{Port: twinPort, BorrowedFrom: reg.Ports[twinPort].SupervisorPID, PrunedCount: pruned}, nil
	}

	isReservedByOther := func(p int) bool {
		res, ok := reg.Ports[p]
		return ok && (req.InstanceID == "" || res.InstanceID != req.InstanceID)
	}

	canUse := func(p int) bool {
		if p < 1 || p > 65535 {
			return false
		}
		if _, skip := excluded[p]; skip {
			return false
		}
		if isReservedByOther(p) {
			return false
		}
		return probe(p)
	}

	// fromRange returns the first port that can be used, or 0.
	fromRange := func() int {
		avoid := map[int]bool{}
		if req.Avoid != nil {
			avoid = req.Avoid()
		}
		const size = RangeEnd - RangeStart + 1
		first := max(req.First-RangeStart, 0)
		for _, avoided := range []bool{false, true} {
			for i := range size {
				if p := RangeStart + (first+i)%size; avoid[p] == avoided && canUse(p) {
					return p
				}
			}
		}
		return 0
	}

	record := func(p int) {
		reg.Ports[p] = sandbox.PortReservation{
			Port:              p,
			InstanceID:        req.InstanceID,
			InstanceName:      req.InstanceName,
			SupervisorPID:     req.SupervisorPID,
			SupervisorStartID: req.SupervisorStartID,
			DBPID:             req.DBPID,
			DBStartID:         req.DBStartID,
			ReservedAt:        time.Now().UTC(),
		}
	}

	if req.PinnedPort > 0 {
		if req.PinnedPort > 65535 {
			return AllocateResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("pinned port %d is out of valid range 1-65535", req.PinnedPort), nil)
		}
		if !canUse(req.PinnedPort) {
			return AllocateResult{}, sandbox.NewExitErrorWithHint(
				sandbox.ExitRuntime,
				fmt.Sprintf("port %d on 127.0.0.1 is in use", req.PinnedPort),
				"another program uses it; choose another port, or --port 0 for a free one",
				nil,
			).Because(sandbox.ReasonPortInUse)
		}
		record(req.PinnedPort)
		return AllocateResult{
			Port:        req.PinnedPort,
			PrunedCount: pruned,
		}, nil
	}

	if req.PreferredPort > 0 {
		if canUse(req.PreferredPort) {
			record(req.PreferredPort)
			return AllocateResult{
				Port:        req.PreferredPort,
				PrunedCount: pruned,
			}, nil
		}
		if p := fromRange(); p > 0 {
			record(p)
			return AllocateResult{
				Port:            p,
				FallbackWarning: fmt.Sprintf("port %d is in use by another program, the sandbox has port %d now", req.PreferredPort, p),
				PrunedCount:     pruned,
			}, nil
		}
		return AllocateResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("port %d is in use, and no port from %d to %d is free", req.PreferredPort, RangeStart, RangeEnd), nil).Because(sandbox.ReasonPortInUse)
	}

	if p := fromRange(); p > 0 {
		record(p)
		return AllocateResult{
			Port:        p,
			PrunedCount: pruned,
		}, nil
	}

	return AllocateResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("no free ports available in range %d-%d", RangeStart, RangeEnd), nil).Because(sandbox.ReasonPortInUse)
}

// Release removes port from reg.Ports if it is currently reserved by
// instanceID (or unconditionally when instanceID is empty).
func Release(reg *sandbox.PortsRegistry, port int, instanceID string) {
	if reg == nil || reg.Ports == nil || port <= 0 {
		return
	}
	res, ok := reg.Ports[port]
	if !ok {
		return
	}
	if instanceID == "" || res.InstanceID == instanceID {
		delete(reg.Ports, port)
	}
}

// ReleaseForSupervisor removes port from reg.Ports only when it belongs to
// instanceID and either has no recorded SupervisorPID or matches supervisorPID.
func ReleaseForSupervisor(reg *sandbox.PortsRegistry, port int, instanceID string, supervisorPID int) {
	if reg == nil || reg.Ports == nil || port <= 0 {
		return
	}
	res, ok := reg.Ports[port]
	if !ok {
		return
	}
	if instanceID != "" && res.InstanceID != instanceID {
		return
	}
	if supervisorPID > 0 && res.SupervisorPID > 0 && res.SupervisorPID != supervisorPID {
		return
	}
	delete(reg.Ports, port)
}

var bindConflictPatterns = []string{
	"bind on tcp/ip port",
	"address already in use",
	"wsaeaddrinuse",
	"error: 10048",
	"error 10048",
	"only one usage of each socket address",
}

// IsBindConflictError reports whether a MySQL/MariaDB error log tail indicates
// a TCP port bind collision suitable for retrying with a fresh candidate port.
func IsBindConflictError(errorLogTail string) bool {
	if errorLogTail == "" {
		return false
	}
	lower := strings.ToLower(errorLogTail)
	for _, pat := range bindConflictPatterns {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}
