package supervisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/port"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
)

// startSandbox starts a sandbox with the fake server and stops what is left of it
// at the end.
func startSandbox(t *testing.T, fix *testFixture, mutate func(*sandbox.Instance), env ...string) (*Manager, sandbox.Instance, sandbox.RuntimeState) {
	t.Helper()
	inst := fix.createInstance(t, "shop", mutate)
	mgr := fix.newManager(env...)
	rt, err := mgr.StartDetached(context.Background(), inst, 0)
	if err != nil {
		t.Fatalf("StartDetached: %v", err)
	}
	t.Cleanup(func() { stopInstanceCleanup(t, mgr, inst, rt.Port) })
	return mgr, inst, rt
}

// stopLocked calls Stop the way the commands do and tells how long it took.
func stopLocked(t *testing.T, mgr *Manager, inst sandbox.Instance, opts StopOpts) (time.Duration, error) {
	t.Helper()
	return stopLockedCtx(t, context.Background(), mgr, inst, opts)
}

func stopLockedCtx(t *testing.T, ctx context.Context, mgr *Manager, inst sandbox.Instance, opts StopOpts) (time.Duration, error) {
	t.Helper()
	lock := lockInstance(t, mgr.Layout, inst.ID)
	defer func() { _ = lock.Release() }()
	start := time.Now()
	err := mgr.Stop(ctx, inst, opts)
	return time.Since(start), err
}

func waitGone(t *testing.T, rt sandbox.RuntimeState, limit time.Duration) {
	t.Helper()
	if !waitUntil(limit, func() bool {
		return !procinfo.IsAlive(rt.DBPID, rt.DBStartID) && !procinfo.IsAlive(rt.SupervisorPID, rt.SupervisorStartID)
	}) {
		t.Fatalf("server or supervisor still run after %s", limit)
	}
}

func wantState(t *testing.T, mgr *Manager, inst sandbox.Instance, want sandbox.InstanceState) sandbox.RuntimeState {
	t.Helper()
	rt, err := mgr.Status(context.Background(), inst)
	if err != nil || rt.State != want {
		t.Errorf("state = %q, %v, want %q (%s)", rt.State, err, want, rt.LastCrashSummary)
	}
	return rt
}

func shutDownCleanly(fix *testFixture, inst sandbox.Instance) bool {
	_, err := os.Stat(filepath.Join(fix.layout.DataDir(inst.ID), cleanMarker))
	return err == nil
}

// A big buffer pool or a slow disk: the server needs longer than the caller waits.
func TestServerThatStopsAfterTheTimeoutIsStopped(t *testing.T) {
	fix := newTestFixture(t)
	mgr, inst, rt := startSandbox(t, fix, nil, "DBBOX_TEST_STOP_DELAY_MS=2500")

	took, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Timeout: 500 * time.Millisecond})
	if !errors.Is(err, sandbox.ErrStillStopping) {
		t.Fatalf("Stop = %v, want %v", err, sandbox.ErrStillStopping)
	}
	if took > 2*time.Second {
		t.Errorf("Stop took %s, the timeout was 0.5 s", took)
	}
	now := wantState(t, mgr, inst, sandbox.StateRunning)
	if now.StopRequestedAt == nil {
		t.Error("nothing tells that the server is shutting down")
	}
	if now.Settings == nil || rt.Settings == nil || *now.Settings != *rt.Settings {
		t.Errorf("settings of the server = %+v, before %+v", now.Settings, rt.Settings)
	}

	waitGone(t, rt, 10*time.Second)
	if !shutDownCleanly(fix, inst) {
		t.Error("the server was killed")
	}
	wantState(t, mgr, inst, sandbox.StateStopped)
	onDisk, err := sandbox.ReadRuntimeState(fix.layout.RuntimeJSONPath(inst.ID))
	if err != nil || onDisk.State != sandbox.StateStopped || onDisk.StopRequestedAt != nil {
		t.Errorf("runtime.json = %+v, %v", onDisk, err)
	}
	if reg, err := sandbox.ReadPortsRegistry(fix.layout.PortsPath()); err != nil || len(reg.Ports) != 0 {
		t.Errorf("ports = %v, %v, want none", reg.Ports, err)
	}
}

// Repeating the command goes on waiting for the same shutdown.
func TestStopAgainWaitsForTheExit(t *testing.T) {
	fix := newTestFixture(t)
	mgr, inst, _ := startSandbox(t, fix, nil, "DBBOX_TEST_STOP_DELAY_MS=2500")
	if _, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Timeout: 300 * time.Millisecond}); !errors.Is(err, sandbox.ErrStillStopping) {
		t.Fatal(err)
	}
	if _, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Timeout: 20 * time.Second}); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
	if !shutDownCleanly(fix, inst) {
		t.Error("the server was killed")
	}
	wantState(t, mgr, inst, sandbox.StateStopped)
}

// --force only decides what happens at the end of the timeout.
func TestForceKillsAtTheEndOfTheTimeout(t *testing.T) {
	for _, tc := range []struct {
		name      string
		timeout   time.Duration
		wantClean bool
	}{
		{"long enough", 20 * time.Second, true},
		{"too short", 700 * time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fix := newTestFixture(t)
			mgr, inst, _ := startSandbox(t, fix, nil, "DBBOX_TEST_STOP_DELAY_MS=6000")
			took, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Force: true, Timeout: tc.timeout})
			if err != nil {
				t.Fatalf("Stop: %v", err)
			}
			if got := shutDownCleanly(fix, inst); got != tc.wantClean {
				t.Errorf("clean shutdown = %v after %s, want %v", got, took, tc.wantClean)
			}
			if !tc.wantClean && took > 5*time.Second { // the server needs 6
				t.Errorf("Stop took %s, the timeout was %s", took, tc.timeout)
			}
			wantState(t, mgr, inst, sandbox.StateStopped)
		})
	}
}

// Somebody has cleaned /tmp or the token is gone: the server itself can still be
// asked, also with --force.
func TestStopWithoutTheControlChannel(t *testing.T) {
	for _, force := range []bool{false, true} {
		fix := newTestFixture(t)
		mgr, inst, rt := startSandbox(t, fix, nil)
		if rt.ControlNetwork == "unix" {
			if err := os.Remove(rt.ControlEndpoint); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Remove(fix.layout.ControlTokenPath(inst.ID)); err != nil {
			t.Fatal(err)
		}
		if _, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Force: force, Timeout: 20 * time.Second}); err != nil {
			t.Fatalf("Stop(force=%v): %v", force, err)
		}
		if !shutDownCleanly(fix, inst) {
			t.Errorf("force=%v: the server was killed", force)
		}
		wantState(t, mgr, inst, sandbox.StateStopped)
		waitGone(t, rt, 5*time.Second)
		wantState(t, mgr, inst, sandbox.StateStopped)
	}
}

// All connections are in use: SHUTDOWN can't be sent.
func TestStopWhenSQLIsImpossible(t *testing.T) {
	fix := newTestFixture(t)
	mgr, inst, rt := startSandbox(t, fix, nil, "DBBOX_TEST_FAKEDB_MODE=refuse-shutdown")

	took, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Timeout: 20 * time.Second})
	if runtime.GOOS != "windows" {
		if err != nil || !shutDownCleanly(fix, inst) {
			t.Errorf("Stop = %v, clean = %v: SIGTERM must do it", err, shutDownCleanly(fix, inst))
		}
		return
	}

	if err == nil || errors.Is(err, sandbox.ErrStillStopping) || !strings.Contains(err.Error(), "too many connections") {
		t.Errorf("Stop = %v, want the reason", err)
	}
	if took > 5*time.Second {
		t.Errorf("Stop took %s although the server never got a request", took)
	}
	if now := wantState(t, mgr, inst, sandbox.StateRunning); now.StopRequestedAt != nil {
		t.Error("the state says that a server shuts down that knows nothing of it")
	}
	if took, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Force: true, Timeout: 20 * time.Second}); err != nil || took > 8*time.Second {
		t.Errorf("Stop with force = %v after %s", err, took)
	}
	waitGone(t, rt, 5*time.Second)
	wantState(t, mgr, inst, sandbox.StateStopped)
}

// The state must not hide that the server has died while it was shutting down. After
// its last message the data is safe, whatever the exit code is.
func TestExitCodeOfTheShutdown(t *testing.T) {
	for mode, want := range map[string]sandbox.InstanceState{
		"crash-at-shutdown":    sandbox.StateCrashed,
		"crash-after-shutdown": sandbox.StateStopped,
	} {
		fix := newTestFixture(t)
		mgr, inst, _ := startSandbox(t, fix, nil, "DBBOX_TEST_FAKEDB_MODE="+mode)
		_, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Timeout: 20 * time.Second})
		if failed := err != nil && strings.Contains(err.Error(), "exit code 3"); failed != (want == sandbox.StateCrashed) {
			t.Errorf("%s: Stop = %v", mode, err)
		}
		wantState(t, mgr, inst, want)
	}
}

// A rollback and the end of "run" delete the data afterwards.
func TestDiscardKillsAtOnce(t *testing.T) {
	fix := newTestFixture(t)
	mgr, inst, _ := startSandbox(t, fix, nil, "DBBOX_TEST_STOP_DELAY_MS=6000")
	if took, err := stopLocked(t, mgr, inst, StopOpts{Discard: true}); err != nil || took > 4*time.Second {
		t.Errorf("Stop with discard = %v after %s", err, took)
	}
	wantState(t, mgr, inst, sandbox.StateStopped)

	eph := fix.createInstance(t, "eph", func(i *sandbox.Instance) { i.Ephemeral = true })
	mgr.Hooks.(*fakeDBHooks).stopDelayMS = 6000
	var end time.Time
	if err := mgr.RunEphemeral(context.Background(), eph, func(sandbox.RuntimeState) error {
		end = time.Now()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(end); took > 4*time.Second {
		t.Errorf("the end of run took %s", took)
	}
}

// Ctrl+C on "down": the command returns, the shutdown goes on, and the next
// command does not have to wait for the timeout of the first one.
func TestInterruptedStop(t *testing.T) {
	fix := newTestFixture(t)
	mgr, inst, rt := startSandbox(t, fix, nil, "DBBOX_TEST_STOP_DELAY_MS=60000")
	ctx, cancel := context.WithCancel(context.Background())
	var interrupted time.Time
	go func() {
		defer cancel()
		waitUntil(30*time.Second, func() bool { // the server takes no connections any more
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rt.Port), time.Second)
			if err == nil {
				_ = conn.Close()
			}
			return err != nil
		})
		interrupted = time.Now()
	}()
	_, err := stopLockedCtx(t, ctx, mgr, inst, StopOpts{Fast: true, Force: true, Timeout: 10 * time.Minute})
	if took := time.Since(interrupted); !errors.Is(err, sandbox.ErrStillStopping) || took > 4*time.Second {
		t.Errorf("interrupted Stop = %v after %s", err, took)
	}
	if !procinfo.IsAlive(rt.DBPID, rt.DBStartID) {
		t.Fatal("the server was killed although nobody waited for the timeout")
	}
	if took, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Force: true, Timeout: time.Second}); err != nil || took > 6*time.Second {
		t.Errorf("Stop with force after it = %v after %s", err, took)
	}
	wantState(t, mgr, inst, sandbox.StateStopped)
}

// Ctrl+C before anything was sent: the server knows nothing of a stop.
func TestStopInterruptedBeforeItIsSent(t *testing.T) {
	fix := newTestFixture(t)
	mgr, inst, _ := startSandbox(t, fix, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := stopLockedCtx(t, ctx, mgr, inst, StopOpts{Fast: true}); !errors.Is(err, context.Canceled) || errors.Is(err, sandbox.ErrStillStopping) {
		t.Errorf("Stop = %v, want %v", err, context.Canceled)
	}
	if now := wantState(t, mgr, inst, sandbox.StateRunning); now.StopRequestedAt != nil {
		t.Error("the state says that the server is shutting down")
	}
}

// An expired TTL never kills a server that is shutting down, and leaves the
// sandbox to a user who does not want to wait.
func TestTTLWaitsForTheShutdown(t *testing.T) {
	ttl := func(i *sandbox.Instance) { i.TTL = "300ms" }
	t.Run("clean", func(t *testing.T) {
		fix := newTestFixture(t)
		mgr, inst, rt := startSandbox(t, fix, ttl, "DBBOX_TEST_STOP_DELAY_MS=2500", "DBBOX_TEST_SHUTDOWN_GRACE_MS=400")
		waitGone(t, rt, 15*time.Second)
		if !shutDownCleanly(fix, inst) {
			t.Error("the server was killed")
		}
		wantState(t, mgr, inst, sandbox.StateStopped)
	})
	t.Run("down --force meanwhile", func(t *testing.T) {
		fix := newTestFixture(t)
		mgr, inst, _ := startSandbox(t, fix, ttl, "DBBOX_TEST_STOP_DELAY_MS=60000")
		if !waitUntil(30*time.Second, func() bool {
			rt, err := mgr.Status(context.Background(), inst)
			return err == nil && rt.StopRequestedAt != nil
		}) {
			t.Fatal("the TTL has not expired")
		}
		if took, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Force: true, Timeout: time.Second}); err != nil || took > 6*time.Second {
			t.Errorf("Stop with force = %v after %s", err, took)
		}
		wantState(t, mgr, inst, sandbox.StateStopped)
	})
}

// The supervisor is slow to notice that its server is gone. Meanwhile another
// one has started the sandbox again.
func TestOldSupervisorLeavesTheNewStateAlone(t *testing.T) {
	fix := newTestFixture(t)
	_, inst, rt := startSandbox(t, fix, nil)
	lock := lockInstance(t, fix.layout, inst.ID)
	if err := forceKillPID(rt.DBPID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond) // the old supervisor waits for the lock now
	next := sandbox.RuntimeState{State: sandbox.StateRunning, DBPID: os.Getpid(), DBStartID: "x", SupervisorPID: os.Getpid(), SupervisorStartID: "x", Port: rt.Port}
	if err := sandbox.WriteRuntimeState(fix.layout.RuntimeJSONPath(inst.ID), next); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.WriteControlToken(fix.layout.ControlTokenPath(inst.ID), "0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	_ = lock.Release()

	waitGone(t, rt, 10*time.Second)
	got, err := sandbox.ReadRuntimeState(fix.layout.RuntimeJSONPath(inst.ID))
	if err != nil || got.State != sandbox.StateRunning || got.DBPID != os.Getpid() {
		t.Errorf("runtime.json = %+v, %v, want the one of the new supervisor", got, err)
	}
	if _, err := os.Stat(fix.layout.ControlTokenPath(inst.ID)); err != nil {
		t.Errorf("the control token of the new supervisor is gone: %v", err)
	}
	_ = os.Remove(fix.layout.RuntimeJSONPath(inst.ID)) // it names this process
}

// Without a supervisor nobody sees how the server ends. Its log tells it.
func TestOrphanThatStopsAfterTheTimeout(t *testing.T) {
	for mode, want := range map[string]sandbox.InstanceState{"normal": sandbox.StateStopped, "crash-at-shutdown": sandbox.StateCrashed} {
		t.Run(mode, func(t *testing.T) {
			fix := newTestFixture(t)
			inst := fix.createInstance(t, "orphan", nil)
			mgr := fix.newManager()
			rt := startOrphan(t, fix, inst, "--mode="+mode, "--stop-delay-ms=1500")
			if _, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Timeout: 700 * time.Millisecond}); !errors.Is(err, sandbox.ErrStillStopping) {
				t.Errorf("Stop = %v, want %v", err, sandbox.ErrStillStopping)
			}
			if now := wantState(t, mgr, inst, sandbox.StateRunning); now.StopRequestedAt == nil {
				t.Error("nothing tells that the server is shutting down")
			}
			waitGone(t, rt, 10*time.Second)
			wantState(t, mgr, inst, want)
		})
	}
}

// startOrphan starts a fake server without a supervisor.
func startOrphan(t *testing.T, fix *testFixture, inst sandbox.Instance, args ...string) sandbox.RuntimeState {
	t.Helper()
	reg := sandbox.PortsRegistry{Ports: map[int]sandbox.PortReservation{}}
	alloc, err := port.Allocate(&reg, fix.layout, port.AllocateRequest{InstanceID: inst.ID})
	if err != nil {
		t.Fatal(err)
	}
	log, err := openOwnerOnlyAppendLog(fix.layout.ErrorLogPath(inst.ID))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	cmd := exec.Command(fix.fakeDBBin, append([]string{
		"__fakedb",
		fmt.Sprintf("--port=%d", alloc.Port),
		"--datadir=" + fix.layout.DataDir(inst.ID),
		"--owner-id=" + inst.OwnerID,
	}, args...)...)
	cmd.Env = append(os.Environ(), helperEnvVar+"=1")
	cmd.Stderr = log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	if !waitUntil(20*time.Second, func() bool {
		resp, err := fakeDBQuery(context.Background(), alloc.Port, "PING")
		return err == nil && strings.HasPrefix(resp, "OK "+inst.OwnerID)
	}) {
		t.Fatal("the fake server does not answer")
	}
	info, err := procinfo.Inspect(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	rt := sandbox.RuntimeState{
		State: sandbox.StateRunning, Port: alloc.Port, DBPID: info.PID, DBStartID: info.StartID, DataDir: fix.layout.DataDir(inst.ID),
	}
	if err := sandbox.WriteRuntimeState(fix.layout.RuntimeJSONPath(inst.ID), rt); err != nil {
		t.Fatal(err)
	}
	return rt
}
