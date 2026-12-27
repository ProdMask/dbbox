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

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/procinfo"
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
	SupervisorStartNS int64
	DBPID             int
	DBCreateTimeNS    int64
	// PinnedPort enforces a specific port (from explicit --port); failure
	// returns *sandbox.ExitError with sandbox.ExitRuntime (1).
	PinnedPort int
	// PreferredPort requests preserving a prior port on restart/snapshot;
	// if unavailable and unpinned, Allocate falls back to RangeStart..RangeEnd
	// and populates AllocateResult.FallbackWarning.
	PreferredPort int
	// Exclude skips candidate ports already attempted during bind-conflict retries.
	Exclude []int
}

// AllocateResult describes an allocated port reservation.
type AllocateResult struct {
	Port            int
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

// PruneDeadReservations removes every reservation from reg whose SupervisorPID
// AND DBPID are both confirmed dead (via procinfo.IsAlive). Returns the number
// of removed entries.
func PruneDeadReservations(reg *sandbox.PortsRegistry) int {
	if reg == nil || len(reg.Ports) == 0 {
		return 0
	}
	pruned := 0
	for p, res := range reg.Ports {
		supAlive := res.SupervisorPID > 0 && procinfo.IsAlive(res.SupervisorPID, res.SupervisorStartNS)
		dbAlive := res.DBPID > 0 && procinfo.IsAlive(res.DBPID, res.DBCreateTimeNS)
		if !supAlive && !dbAlive {
			delete(reg.Ports, p)
			pruned++
		}
	}
	return pruned
}

// Allocate prunes dead reservations, selects an available port according to
// req (pinned, preferred with fallback, or automatic in RangeStart..RangeEnd),
// and records the resulting PortReservation in reg.Ports.
func Allocate(reg *sandbox.PortsRegistry, req AllocateRequest) (AllocateResult, error) {
	return allocateWithProbe(reg, req, ProbeAvailable)
}

func allocateWithProbe(reg *sandbox.PortsRegistry, req AllocateRequest, probe func(int) bool) (AllocateResult, error) {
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

	pruned := PruneDeadReservations(reg)

	excluded := make(map[int]struct{}, len(req.Exclude))
	for _, p := range req.Exclude {
		excluded[p] = struct{}{}
	}

	isReservedByOther := func(p int) bool {
		res, ok := reg.Ports[p]
		if !ok {
			return false
		}
		if req.InstanceID != "" && res.InstanceID == req.InstanceID {
			if res.SupervisorPID > 0 && req.SupervisorPID > 0 && res.SupervisorPID != req.SupervisorPID && procinfo.IsAlive(res.SupervisorPID, res.SupervisorStartNS) {
				return true
			}
			return false
		}
		return true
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

	record := func(p int) {
		reg.Ports[p] = sandbox.PortReservation{
			Port:              p,
			InstanceID:        req.InstanceID,
			InstanceName:      req.InstanceName,
			SupervisorPID:     req.SupervisorPID,
			SupervisorStartNS: req.SupervisorStartNS,
			DBPID:             req.DBPID,
			DBCreateTimeNS:    req.DBCreateTimeNS,
			ReservedAt:        time.Now().UTC(),
		}
	}

	if req.PinnedPort > 0 {
		if req.PinnedPort > 65535 {
			return AllocateResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("pinned port %d is out of valid range 1-65535", req.PinnedPort), nil)
		}
		if !canUse(req.PinnedPort) {
			return AllocateResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("pinned port %d is unavailable on 127.0.0.1", req.PinnedPort), nil)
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
		for p := RangeStart; p <= RangeEnd; p++ {
			if canUse(p) {
				record(p)
				return AllocateResult{
					Port:            p,
					FallbackWarning: fmt.Sprintf("preferred port %d is occupied; fell back to port %d", req.PreferredPort, p),
					PrunedCount:     pruned,
				}, nil
			}
		}
		return AllocateResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("preferred port %d is occupied and no free ports remain in %d-%d", req.PreferredPort, RangeStart, RangeEnd), nil)
	}

	for p := RangeStart; p <= RangeEnd; p++ {
		if canUse(p) {
			record(p)
			return AllocateResult{
				Port:        p,
				PrunedCount: pruned,
			}, nil
		}
	}

	return AllocateResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("no free ports available in range %d-%d", RangeStart, RangeEnd), nil)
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
