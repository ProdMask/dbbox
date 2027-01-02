package supervisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

// startTogether starts a sandbox from n callers at the same moment.
func startTogether(mgr *Manager, inst sandbox.Instance, n int) ([]sandbox.RuntimeState, []error) {
	states, errs := make([]sandbox.RuntimeState, n), make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { states[i], errs[i] = mgr.StartDetached(context.Background(), inst, inst.PinnedPort) })
	}
	wg.Wait()
	return states, errs
}

// Each caller starts a supervisor of its own. One of them starts the server, the
// others find it, also when the supervisor of the last run is not gone yet.
func TestSeveralCallersStartTheSameSandbox(t *testing.T) {
	for _, name := range []string{"automatic port", "fixed port"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fix := newTestFixture(t)
			mgr, inst, first := startSandbox(t, fix, func(i *sandbox.Instance) {
				// Not from the range of dbbox: the tests of other packages take ports there.
				if name == "fixed port" {
					i.PinnedPort = freePort(t)
				} else {
					i.LastPort = freePort(t)
				}
			})
			for round := range 4 {
				if _, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Timeout: 20 * time.Second}); err != nil {
					t.Fatal(err)
				}
				states, errs := startTogether(mgr, inst, 4)
				for i, rt := range states {
					if errs[i] != nil || rt.Port != first.Port || rt.DBPID != states[0].DBPID {
						t.Errorf("round %d, caller %d: port %d, server %d, %v, want port %d and server %d", round, i, rt.Port, rt.DBPID, errs[i], first.Port, states[0].DBPID)
					}
				}
			}
			stored, err := sandbox.ReadInstance(fix.layout.InstanceJSONPath(inst.ID))
			if err != nil || stored.LastPort != first.Port {
				t.Errorf("last port %d, %v, want %d", stored.LastPort, err, first.Port)
			}
			if reg, err := sandbox.ReadPortsRegistry(fix.layout.PortsPath()); err != nil || len(reg.Ports) != 1 {
				t.Errorf("ports: %v, %v, want one", reg.Ports, err)
			}
		})
	}
}

// The others wait for the first one, and then do it themselves.
func TestTheFirstOfSeveralCallersFails(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "shop", func(i *sandbox.Instance) { i.PinnedPort = freePort(t) })
	mgr := fix.newManager("DBBOX_TEST_FAKEDB_MODE=fail-once", "DBBOX_TEST_MARKER_FILE="+filepath.Join(t.TempDir(), "failed"))
	t.Cleanup(func() { stopInstanceCleanup(t, mgr, inst, inst.PinnedPort) })
	states, errs := startTogether(mgr, inst, 3)
	failed := 0
	for i, err := range errs {
		if err != nil {
			failed++
			if !strings.Contains(err.Error(), "this start fails") {
				t.Errorf("caller %d: %v", i, err)
			}
		} else if states[i].Port != inst.PinnedPort {
			t.Errorf("caller %d: port %d, want %d", i, states[i].Port, inst.PinnedPort)
		}
	}
	if failed != 1 {
		t.Errorf("%d of 3 failed, want 1", failed)
	}
}

// reserveForOther registers a port for another living process that says it
// supervises the sandbox.
func reserveForOther(t *testing.T, fix *testFixture, inst sandbox.Instance, port int) *exec.Cmd {
	t.Helper()
	other := exec.Command(fix.fakeDBBin, "__sleeper")
	other.Env = append(os.Environ(), helperEnvVar+"=1")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Process.Kill(); _ = other.Wait() })
	info, err := procinfo.Inspect(other.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if err := sandbox.WritePortsRegistry(fix.layout.PortsPath(), sandbox.PortsRegistry{Ports: map[int]sandbox.PortReservation{
		port: {Port: port, InstanceID: inst.ID, SupervisorPID: info.PID, SupervisorStartID: info.StartID},
	}}); err != nil {
		t.Fatal(err)
	}
	return other
}

// After "down" the old supervisor lives on for a moment and still has the port.
func TestStartWaitsForASupervisorThatIsEnding(t *testing.T) {
	fix := newTestFixture(t)
	port := freePort(t)
	inst := fix.createInstance(t, "shop", func(i *sandbox.Instance) { i.LastPort = port })
	old := reserveForOther(t, fix, inst, port)
	time.AfterFunc(1500*time.Millisecond, func() { _ = old.Process.Kill() })
	mgr := fix.newManager()
	rt, err := mgr.StartDetached(context.Background(), inst, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopInstanceCleanup(t, mgr, inst, rt.Port) })
	if rt.Port != port || rt.PortFallbackWarning != "" {
		t.Errorf("port %d (%s), want %d", rt.Port, rt.PortFallbackWarning, port)
	}
}

func TestStartNamesTheProcessThatKeepsThePort(t *testing.T) {
	fix := newTestFixture(t)
	port := freePort(t)
	inst := fix.createInstance(t, "shop", func(i *sandbox.Instance) { i.LastPort, i.BootTimeout = port, "2s" })
	other := reserveForOther(t, fix, inst, port)
	mgr := fix.newManager()
	_, err := mgr.StartDetached(context.Background(), inst, 0)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("process %d", other.Process.Pid)) || !strings.Contains(err.Error(), "2s") || sandbox.ReasonOf(err) != sandbox.ReasonBusy {
		t.Errorf("StartDetached = %v (reason %q), want one that names process %d", err, sandbox.ReasonOf(err), other.Process.Pid)
	}
	t.Cleanup(func() { stopInstanceCleanup(t, mgr, inst, 0) })
	// Ctrl+C is not the fault of that process.
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	inst.BootTimeout = "30s"
	if _, err := mgr.StartDetached(ctx, inst, 0); !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "process") {
		t.Errorf("cancelled StartDetached = %v", err)
	}
}

// A supervisor that wants another port finds the server of the first one.
func TestStartWithAnotherPortWhileItRuns(t *testing.T) {
	fix := newTestFixture(t)
	mgr, inst, running := startSandbox(t, fix, nil)
	inst.PinnedPort = freePort(t)
	if err := sandbox.WriteInstance(fix.layout.InstanceJSONPath(inst.ID), inst); err != nil {
		t.Fatal(err)
	}
	rt, err := mgr.StartDetached(context.Background(), inst, inst.PinnedPort)
	if err != nil || rt.DBPID != running.DBPID || rt.Port != running.Port {
		t.Errorf("StartDetached = %+v, %v, want the server on port %d", rt, err, running.Port)
	}
	if reg, err := sandbox.ReadPortsRegistry(fix.layout.PortsPath()); err != nil || len(reg.Ports) != 1 || reg.Ports[running.Port].InstanceID != inst.ID {
		t.Errorf("ports: %v, %v, want only %d", reg.Ports, err, running.Port)
	}
}

// The address of a stopped sandbox is in somebody's .env file. It must not lead to
// another database, and it is still the right one after the next start.
func TestNewSandboxLeavesThePortsOfStoppedOnesAlone(t *testing.T) {
	fix := newTestFixture(t)
	mgr, shop, first := startSandbox(t, fix, nil)
	if _, err := stopLocked(t, mgr, shop, StopOpts{Fast: true, Timeout: 20 * time.Second}); err != nil {
		t.Fatal(err)
	}
	waitGone(t, first, 10*time.Second)
	fix.createInstance(t, "fixed", func(i *sandbox.Instance) { i.PinnedPort = first.Port + 1 })
	damaged := filepath.Join(fix.layout.StateDir, "i", "damaged2")
	if err := os.Mkdir(damaged, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(damaged, "instance.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}

	blog := fix.createInstance(t, "blog", nil)
	second, err := mgr.StartDetached(context.Background(), blog, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopInstanceCleanup(t, mgr, blog, second.Port) })
	if second.Port == first.Port || second.Port == first.Port+1 {
		t.Errorf("the new sandbox got port %d, which is that of a stopped one", second.Port)
	}
	again, err := mgr.StartDetached(context.Background(), shop, 0)
	if err == nil && strings.Contains(again.PortFallbackWarning, fmt.Sprintf("port %d is in use", first.Port)) {
		t.Skip("a test of another package has taken the port meanwhile")
	}
	if err != nil || again.Port != first.Port || again.PortFallbackWarning != "" {
		t.Errorf("the old one is on port %d (%s), %v, want %d", again.Port, again.PortFallbackWarning, err, first.Port)
	}
}
