// Package supervisor manages local database daemon lifecycles in both
// ephemeral/foreground mode (Mode A) and detached background mode (Mode B),
// enforcing native OS process containment, non-nested lock ordering,
// authenticated local control IPC, TTL/idle-TTL expiry, and two-tier
// ownership verification before destructive operations.
package supervisor

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/flock"
	"github.com/ProdMask/dbbox/pkg/sandbox/port"
	"github.com/ProdMask/dbbox/pkg/sandbox/procinfo"
)

const (
	maxBootAttempts         = 5
	defaultBootTimeout      = 45 * time.Second
	defaultStopTimeout      = 30 * time.Second
	defaultShutdownGrace    = 15 * time.Second
	defaultQuiesceGrace     = 45 * time.Second
	defaultWatchGrace       = 10 * time.Second
	defaultIdlePollInterval = 30 * time.Second
	maxErrorLogTailBytes    = 8192
	maxIPCMessageBytes      = 4096
)

// DaemonHooks decouples the process supervisor from concrete database engine
// implementations so supervisor never imports engine or snapshot packages.
type DaemonHooks interface {
	ExpectedExeNames(engineFamily string) []string
	BuildStartArgs(inst sandbox.Instance, port int, socketPath, initSQLPath string) (bin string, args []string, err error)
	GenerateBootstrapSQL(inst sandbox.Instance, creds sandbox.Credentials) (string, error)
	GeneratePerBootInitSQL(inst sandbox.Instance, creds sandbox.Credentials) (string, error)
	WaitAndVerifyReady(ctx context.Context, inst sandbox.Instance, port int, socketPath string, creds sandbox.Credentials) error
	QueryIdleStatus(ctx context.Context, inst sandbox.Instance, port int, socketPath string, creds sandbox.Credentials) (threadsConnected int64, questions int64, err error)
	QuiesceAndShutdown(ctx context.Context, inst sandbox.Instance, port int, socketPath string, creds sandbox.Credentials, fast bool) error
	ClassifyStartupError(engineFamily string, exitCode int, errorLogTail string) *sandbox.DiagnosedError
}

// IntentReconciler optionally reconciles an interrupted snapshot restore
// journal under instance.lock before starting the daemon.
type IntentReconciler func(instDir string) error

// StopOpts controls how Stop shuts down a running or orphaned sandbox.
type StopOpts struct {
	Fast    bool
	Force   bool
	Timeout time.Duration
}

// ReadinessFrame is the single JSON frame emitted on stdout by a detached
// supervisor or watchdog once boot succeeds or fails.
type ReadinessFrame struct {
	OK       bool                 `json:"ok"`
	Runtime  sandbox.RuntimeState `json:"runtime,omitempty"`
	Error    string               `json:"error,omitempty"`
	ExitCode int                  `json:"exit_code,omitempty"`
	Hint     string               `json:"hint,omitempty"`
}

// Manager coordinates Mode A (ephemeral), Mode B (detached supervisor),
// authenticated shutdown, and status reconciliation for sandboxes under Layout.
type Manager struct {
	Layout          sandbox.Layout
	SelfCmd         []string // e.g. []string{"__supervise"}
	WatchCmd        []string // e.g. []string{"__watch"}
	Hooks           DaemonHooks
	ReconcileIntent IntentReconciler

	// Optional overrides for testing or embedding.
	Executable       string
	ExtraEnv         []string
	IdlePollInterval time.Duration
	ShutdownGrace    time.Duration
}

type spawnConfig struct {
	Bin          string
	Args         []string
	ErrorLogPath string
	CPUs         int
	ExtraEnv     []string
}

type containedDaemon interface {
	PID() int
	CreateTimeNS() int64
	JobHandle() uintptr
	Done() <-chan struct{}
	ExitStatus() (int, error)
	ForceKill() error
	Close() error
}

// StartDetached launches a detached per-instance supervisor process (Mode B)
// using cross-platform stdio cancel/readiness pipes and waits for its single
// JSON readiness frame. Callers MUST NOT hold instance.lock when calling
// StartDetached.
func (m *Manager) StartDetached(ctx context.Context, inst sandbox.Instance, preferredPort int) (sandbox.RuntimeState, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if inst.ID == "" {
		return sandbox.RuntimeState{}, sandbox.NewExitError(sandbox.ExitUsage, "instance ID is empty", nil)
	}

	exe, err := m.executablePath()
	if err != nil {
		return sandbox.RuntimeState{}, sandbox.NewExitError(sandbox.ExitRuntime, "resolve executable path for detached supervisor", err)
	}

	selfCmd := m.SelfCmd
	if len(selfCmd) == 0 {
		selfCmd = []string{"__supervise"}
	}
	args := make([]string, 0, len(selfCmd)+4)
	args = append(args, selfCmd...)
	args = append(args, "--instance", inst.ID)
	if preferredPort > 0 {
		args = append(args, "--preferred-port", strconv.Itoa(preferredPort))
	}

	bootTimeout := parseDurationOrDefault(inst.BootTimeout, defaultBootTimeout)
	bootCtx, cancel := context.WithTimeout(ctx, bootTimeout)
	defer cancel()

	cancelR, cancelW, err := os.Pipe()
	if err != nil {
		return sandbox.RuntimeState{}, sandbox.NewExitError(sandbox.ExitRuntime, "create supervisor cancel pipe", err)
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		_ = cancelR.Close()
		_ = cancelW.Close()
		return sandbox.RuntimeState{}, sandbox.NewExitError(sandbox.ExitRuntime, "create supervisor readiness pipe", err)
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		_ = cancelR.Close()
		_ = cancelW.Close()
		_ = readyR.Close()
		_ = readyW.Close()
		return sandbox.RuntimeState{}, sandbox.NewExitError(sandbox.ExitRuntime, "open devnull for supervisor stderr", err)
	}

	env := m.childEnv()
	cmd, err := startDetachedProcess(exe, args, env, cancelR, readyW, devNull)
	_ = cancelR.Close()
	_ = readyW.Close()
	_ = devNull.Close()
	if err != nil {
		_ = cancelW.Close()
		_ = readyR.Close()
		return sandbox.RuntimeState{}, sandbox.NewExitError(sandbox.ExitRuntime, "launch detached supervisor", err)
	}

	type readResult struct {
		data []byte
		err  error
	}
	readCh := make(chan readResult, 1)
	go func() {
		data, rerr := io.ReadAll(io.LimitReader(readyR, 1<<20))
		readCh <- readResult{data: data, err: rerr}
	}()

	var res readResult
	select {
	case res = <-readCh:
		_ = readyR.Close()
		_ = cancelW.Close()
	case <-bootCtx.Done():
		// Signal immediate EOF cancellation to supervisor via stdin cancel pipe.
		_ = cancelW.Close()
		var drained readResult
		var gotFrame bool
		waitDrain := time.NewTimer(5 * time.Second)
		select {
		case drained = <-readCh:
			gotFrame = true
		case <-waitDrain.C:
		}
		waitDrain.Stop()
		_ = readyR.Close()

		// If the supervisor already committed boot and emitted an OK readiness
		// frame right before seeing stdin EOF, shut our spawned supervisor down
		// cleanly via authenticated IPC instead of blindly killing it.
		var frame ReadinessFrame
		if gotFrame && drained.err == nil && json.Unmarshal([]byte(strings.TrimSpace(string(drained.data))), &frame) == nil && frame.OK {
			if cmd.Process != nil && frame.Runtime.SupervisorPID == cmd.Process.Pid {
				m.cleanupCancelledDetachedBoot(inst, frame.Runtime, cmd)
			} else {
				// Frame came from a different pre-existing supervisor (idempotent return);
				// only wait for our short-lived child to exit.
				waitCmdWithTimeout(cmd, 3*time.Second)
			}
		} else {
			waitCmdWithTimeout(cmd, 5*time.Second)
		}

		if errors.Is(bootCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return sandbox.RuntimeState{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("sandbox %q boot timed out after %s", inst.Name, bootTimeout), bootCtx.Err())
		}
		return sandbox.RuntimeState{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("sandbox %q boot cancelled", inst.Name), bootCtx.Err())
	}

	if res.err != nil {
		waitCmdWithTimeout(cmd, 3*time.Second)
		return sandbox.RuntimeState{}, sandbox.NewExitError(sandbox.ExitRuntime, "read supervisor readiness frame", res.err)
	}

	trimmed := strings.TrimSpace(string(res.data))
	if trimmed == "" {
		waitCmdWithTimeout(cmd, 3*time.Second)
		supTail := readLogTail(m.Layout.SupervisorLogPath(inst.ID), 0, 2048)
		msg := "supervisor exited before reporting readiness"
		if supTail != "" {
			msg = fmt.Sprintf("%s: %s", msg, strings.TrimSpace(supTail))
		}
		return sandbox.RuntimeState{}, sandbox.NewExitError(sandbox.ExitRuntime, msg, nil)
	}

	var frame ReadinessFrame
	if err := json.Unmarshal([]byte(trimmed), &frame); err != nil {
		waitCmdWithTimeout(cmd, 3*time.Second)
		return sandbox.RuntimeState{}, sandbox.NewExitError(sandbox.ExitRuntime, "decode supervisor readiness frame", err)
	}

	if !frame.OK {
		waitCmdWithTimeout(cmd, 3*time.Second)
		code := frame.ExitCode
		if code <= 0 {
			code = sandbox.ExitRuntime
		}
		return sandbox.RuntimeState{}, sandbox.NewExitErrorWithHint(code, frame.Error, frame.Hint, nil)
	}

	finishDetachedParent(cmd)
	return frame.Runtime, nil
}

// cleanupCancelledDetachedBoot cleanly shuts down a supervisor that committed
// boot right as StartDetached was cancelled, avoiding blind SIGKILL/TerminateProcess.
func (m *Manager) cleanupCancelledDetachedBoot(inst sandbox.Instance, rt sandbox.RuntimeState, cmd *exec.Cmd) {
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var ilock *flock.FileLock
	if _, statErr := os.Stat(m.Layout.InstanceJSONPath(inst.ID)); statErr == nil {
		if l, lerr := flock.Acquire(cleanupCtx, m.Layout.InstanceLockPath(inst.ID)); lerr == nil {
			ilock = l
			_ = ilock.WriteHolderInfo(os.Getpid())
		}
	}

	var shutOK bool
	if rt.ControlNetwork != "" && rt.ControlEndpoint != "" {
		if token, tokErr := sandbox.ReadControlToken(m.Layout.ControlTokenPath(inst.ID)); tokErr == nil && token != "" {
			if err := sendControlShutdown(cleanupCtx, rt.ControlNetwork, rt.ControlEndpoint, token, true, true); err == nil {
				shutOK = true
			}
		}
	}

	if shutOK {
		waitPIDExit(cleanupCtx, rt.SupervisorPID, rt.SupervisorStartNS)
		if rt.DBPID > 0 {
			waitPIDExit(cleanupCtx, rt.DBPID, rt.DBCreateTimeNS)
		}
		waitCmdWithTimeout(cmd, 2*time.Second)
	} else {
		// IPC failed during race cleanup: fall back to verified kill if hooks exist.
		if rt.DBPID > 0 && procinfo.IsAlive(rt.DBPID, rt.DBCreateTimeNS) && m.Hooks != nil {
			if err := procinfo.VerifyTier2ForceKill(rt, m.Hooks.ExpectedExeNames(inst.Engine), m.Layout.DataDir(inst.ID)); err == nil {
				_ = forceKillPID(rt.DBPID)
				waitPIDExit(cleanupCtx, rt.DBPID, rt.DBCreateTimeNS)
			}
		}
		waitCmdWithTimeout(cmd, 2*time.Second)
	}

	m.cleanupRuntimeFiles(inst.ID, rt)
	if ilock != nil {
		if _, statErr := os.Stat(m.Layout.InstanceJSONPath(inst.ID)); statErr == nil {
			_ = m.writeStoppedRuntime(m.Layout.RuntimeJSONPath(inst.ID), inst.ID, rt)
		}
		_ = ilock.Release()
	}
	_ = m.releasePortForSupervisor(context.Background(), rt.Port, inst.ID, rt.SupervisorPID)
}

// RunSupervisorLoop executes the detached Mode B supervisor lifecycle for
// instanceID, reading mid-boot cancellation from os.Stdin and emitting a single
// ReadinessFrame JSON line to os.Stdout.
func (m *Manager) RunSupervisorLoop(ctx context.Context, instanceID string, preferredPort int) error {
	return m.runSupervisorLoopIO(ctx, instanceID, preferredPort, os.Stdin, os.Stdout)
}

func (m *Manager) runSupervisorLoopIO(ctx context.Context, instanceID string, preferredPort int, stdin io.Reader, stdout io.WriteCloser) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Hooks == nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "supervisor hooks not configured", nil)
	}

	logf, closeLog := m.openSupervisorLogger(instanceID)
	defer closeLog()
	logf("supervisor started pid=%d instance=%s preferred_port=%d", os.Getpid(), instanceID, preferredPort)

	var frameOnce sync.Once
	writeReadyFrame := func(frame ReadinessFrame) {
		frameOnce.Do(func() {
			if stdout == nil {
				return
			}
			b, err := json.Marshal(frame)
			if err != nil {
				b = []byte(`{"ok":false,"error":"marshal readiness frame failed","exit_code":1}`)
			}
			b = append(b, '\n')
			_, _ = stdout.Write(b)
			_ = stdout.Close()
		})
	}

	// Cancel pipe watcher guarded by bootCancelMu + bootDone. Disarming under
	// ilock strictly BEFORE committing runtime.json guarantees a clean commit
	// boundary between mid-boot cancellation and steady-state handoff.
	bootCtx, cancelBoot := context.WithCancel(ctx)
	defer cancelBoot()

	var bootCancelMu sync.Mutex
	var bootDisarmed bool
	bootDone := make(chan struct{})
	var bootDoneOnce sync.Once
	disarmCancelPipe := func() {
		bootCancelMu.Lock()
		bootDisarmed = true
		bootCancelMu.Unlock()
		bootDoneOnce.Do(func() { close(bootDone) })
	}

	if stdin != nil {
		go func() {
			buf := make([]byte, 64)
			for {
				_, err := stdin.Read(buf)
				if err != nil {
					bootCancelMu.Lock()
					disarmed := bootDisarmed
					if !disarmed {
						cancelBoot()
					}
					bootCancelMu.Unlock()
					if !disarmed {
						logf("cancel pipe EOF received mid-boot; aborting startup")
					}
					return
				}
			}
		}()
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	// Cancel mid-boot if SIGTERM/SIGINT arrives before steady state. Waiting on
	// sigGuardDone after closing steadyStarted eliminates any signal handoff race.
	steadyStarted := make(chan struct{})
	var steadyStartedOnce sync.Once
	closeSteadyStarted := func() {
		steadyStartedOnce.Do(func() { close(steadyStarted) })
	}
	sigGuardDone := make(chan struct{})
	go func() {
		defer close(sigGuardDone)
		select {
		case sig := <-sigCh:
			logf("signal %v received mid-boot; aborting startup", sig)
			cancelBoot()
		case <-steadyStarted:
		case <-bootCtx.Done():
		}
	}()
	defer closeSteadyStarted()

	selfInfo, _ := procinfo.Inspect(os.Getpid())
	selfStartNS := selfInfo.CreateTimeNS

	var (
		inst          sandbox.Instance
		creds         sandbox.Credentials
		allocatedPort int
		socketPath    string
		daemon        containedDaemon
		ctrlSrv       *controlServer
		rt            sandbox.RuntimeState
		excludedPorts []int
		booted        bool
	)

	for attempt := 1; attempt <= maxBootAttempts; attempt++ {
		if err := bootCtx.Err(); err != nil {
			disarmCancelPipe()
			writeReadyFrame(errorFrame(sandbox.NewExitError(sandbox.ExitRuntime, "startup cancelled", err)))
			return err
		}

		// Peek instance.json before acquiring locks so concurrent rm avoids
		// recreating a deleted instance directory via flock.Acquire.
		peekInst, err := sandbox.ReadInstance(m.Layout.InstanceJSONPath(instanceID))
		if err != nil {
			disarmCancelPipe()
			if errors.Is(err, os.ErrNotExist) {
				logf("instance.json absent before boot attempt %d; exiting cleanly", attempt)
				writeReadyFrame(ReadinessFrame{OK: false, Error: "instance removed concurrently", ExitCode: sandbox.ExitRuntime})
				return nil
			}
			writeReadyFrame(errorFrame(err))
			return err
		}

		if attempt == 1 && peekInst.MinFreeRAMMB > 0 {
			if err := checkMinFreeRAM(peekInst.MinFreeRAMMB); err != nil {
				disarmCancelPipe()
				writeReadyFrame(errorFrame(err))
				return err
			}
		}

		// Tier 1 (global.lock): prune dead PIDs and reserve candidate port.
		// Strictly released before acquiring Tier 2 (instance.lock).
		effPreferred := preferredPort
		if effPreferred <= 0 && peekInst.LastPort > 0 {
			effPreferred = peekInst.LastPort
		}
		allocRes, err := m.allocatePortTier1(bootCtx, port.AllocateRequest{
			InstanceID:        peekInst.ID,
			InstanceName:      peekInst.Name,
			SupervisorPID:     os.Getpid(),
			SupervisorStartNS: selfStartNS,
			PinnedPort:        peekInst.PinnedPort,
			PreferredPort:     effPreferred,
			Exclude:           excludedPorts,
		})
		if err != nil {
			disarmCancelPipe()
			writeReadyFrame(errorFrame(err))
			return err
		}
		allocatedPort = allocRes.Port
		logf("attempt=%d allocated port=%d", attempt, allocatedPort)

		// Guard against concurrent rm deleting <inst> between Step 1 and Step 2.
		if _, statErr := os.Stat(m.Layout.InstanceJSONPath(instanceID)); errors.Is(statErr, os.ErrNotExist) {
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			disarmCancelPipe()
			logf("instance.json removed before instance.lock; exiting cleanly")
			writeReadyFrame(ReadinessFrame{OK: false, Error: "instance removed concurrently", ExitCode: sandbox.ExitRuntime})
			return nil
		}

		// Tier 2 (instance.lock): confirm instance exists, reconcile restore
		// intent, check idempotent running state, boot daemon, write state.
		ilock, err := flock.Acquire(bootCtx, m.Layout.InstanceLockPath(instanceID))
		if err != nil {
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			disarmCancelPipe()
			writeReadyFrame(errorFrame(err))
			return err
		}
		_ = ilock.WriteHolderInfo(os.Getpid())

		inst, err = sandbox.ReadInstance(m.Layout.InstanceJSONPath(instanceID))
		if err != nil {
			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			disarmCancelPipe()
			if errors.Is(err, os.ErrNotExist) {
				logf("instance.json absent under instance.lock; exiting cleanly without booting")
				writeReadyFrame(ReadinessFrame{OK: false, Error: "instance removed concurrently", ExitCode: sandbox.ExitRuntime})
				return nil
			}
			writeReadyFrame(errorFrame(err))
			return err
		}

		if m.ReconcileIntent != nil {
			if err := m.ReconcileIntent(m.Layout.InstanceDir(instanceID)); err != nil {
				_ = ilock.Release()
				_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
				disarmCancelPipe()
				writeReadyFrame(errorFrame(err))
				return err
			}
		}

		// Idempotent running check: if another concurrent supervisor already
		// booted this instance, release our own unused reservation and return its live state.
		if liveRT, alreadyRunning := m.checkAlreadyRunning(instanceID); alreadyRunning {
			_ = ilock.Release()
			if allocatedPort != liveRT.Port {
				_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			}
			disarmCancelPipe()
			logf("instance already running on port=%d pid=%d; returning idempotently", liveRT.Port, liveRT.DBPID)
			writeReadyFrame(ReadinessFrame{OK: true, Runtime: liveRT})
			return nil
		}

		creds, err = sandbox.ReadCredentials(m.Layout.CredentialsPath(instanceID))
		if err != nil {
			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			disarmCancelPipe()
			writeReadyFrame(errorFrame(err))
			return err
		}

		var errLogOffset int64
		var readyErr error
		daemon, socketPath, errLogOffset, readyErr, err = m.launchAndWaitDaemon(bootCtx, inst, creds, allocatedPort, logf, attempt)
		if err != nil {
			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			disarmCancelPipe()
			writeReadyFrame(errorFrame(err))
			return err
		}

		if readyErr != nil {
			// Check whether daemon already exited or needs termination.
			exitedEarly := isDoneClosed(daemon.Done())
			if !exitedEarly {
				_ = daemon.ForceKill()
			}
			_ = daemon.Close()
			if socketPath != "" {
				_ = os.Remove(socketPath)
			}

			exitCode, _ := daemon.ExitStatus()
			tail := readLogTail(m.Layout.ErrorLogPath(instanceID), errLogOffset, maxErrorLogTailBytes)

			// If mid-boot cancel triggered, abort immediately without retrying.
			if bootCtx.Err() != nil {
				_ = ilock.Release()
				_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
				disarmCancelPipe()
				logf("attempt=%d aborted due to cancellation", attempt)
				writeReadyFrame(errorFrame(sandbox.NewExitError(sandbox.ExitRuntime, "startup cancelled", bootCtx.Err())))
				return bootCtx.Err()
			}

			diag := m.Hooks.ClassifyStartupError(inst.Engine, exitCode, tail)
			bindConflict := port.IsBindConflictError(tail) || (diag != nil && diag.Retryable)
			if bindConflict && inst.PinnedPort == 0 && attempt < maxBootAttempts {
				logf("attempt=%d hit port bind conflict on port=%d; retrying", attempt, allocatedPort)
				_ = ilock.Release()
				_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
				excludedPorts = append(excludedPorts, allocatedPort)
				continue
			}

			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			disarmCancelPipe()
			finalErr := formatStartupFailure(readyErr, diag, exitCode, tail)
			logf("attempt=%d failed: %v", attempt, finalErr)
			writeReadyFrame(errorFrame(finalErr))
			return finalErr
		}

		// Boot succeeded! Update instance metadata if needed.
		if !inst.Bootstrapped || inst.LastPort != allocatedPort {
			inst.Bootstrapped = true
			inst.LastPort = allocatedPort
			inst.UpdatedAt = time.Now().UTC()
			if err := sandbox.WriteInstance(m.Layout.InstanceJSONPath(instanceID), inst); err != nil {
				_ = daemon.ForceKill()
				_ = daemon.Close()
				if socketPath != "" {
					_ = os.Remove(socketPath)
				}
				_ = ilock.Release()
				_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
				disarmCancelPipe()
				writeReadyFrame(errorFrame(err))
				return err
			}
		}

		// Start authenticated local control IPC server.
		ctrlSrv, err = m.startControlServer(instanceID)
		if err != nil {
			_ = daemon.ForceKill()
			_ = daemon.Close()
			if socketPath != "" {
				_ = os.Remove(socketPath)
			}
			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			disarmCancelPipe()
			writeReadyFrame(errorFrame(err))
			return err
		}

		// Commit boundary under instance.lock: disarm stdin cancel pipe and wait
		// for the mid-boot signal guard to stop BEFORE writing runtime.json,
		// then abort cleanly if cancellation or SIGTERM/SIGINT already arrived.
		disarmCancelPipe()
		closeSteadyStarted()
		<-sigGuardDone

		cancelErr := bootCtx.Err()
		if cancelErr == nil {
			select {
			case sig := <-sigCh:
				logf("signal %v received before runtime commit; aborting startup", sig)
				cancelErr = fmt.Errorf("startup interrupted by signal %v", sig)
			default:
			}
		}
		if cancelErr != nil {
			_ = ctrlSrv.Close()
			_ = sandbox.RemoveWithRetry(m.Layout.ControlTokenPath(instanceID))
			if socketPath != "" {
				_ = os.Remove(socketPath)
			}
			_ = daemon.ForceKill()
			_ = daemon.Close()
			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			logf("attempt=%d aborted prior to runtime commit: %v", attempt, cancelErr)
			writeReadyFrame(errorFrame(sandbox.NewExitError(sandbox.ExitRuntime, "startup cancelled", cancelErr)))
			return cancelErr
		}

		now := time.Now().UTC()
		rt = sandbox.RuntimeState{
			SchemaVersion:       sandbox.StateSchemaVersion,
			State:               sandbox.StateRunning,
			Host:                "127.0.0.1",
			Port:                allocatedPort,
			Socket:              socketPath,
			DBPID:               daemon.PID(),
			DBCreateTimeNS:      daemon.CreateTimeNS(),
			SupervisorPID:       os.Getpid(),
			SupervisorStartNS:   selfStartNS,
			ControlEndpoint:     ctrlSrv.endpoint,
			ControlNetwork:      ctrlSrv.network,
			DataDir:             m.Layout.DataDir(instanceID),
			StartedAt:           now,
			PortFallbackWarning: allocRes.FallbackWarning,
		}
		if ttl := parseOptionalDuration(inst.TTL); ttl > 0 {
			exp := now.Add(ttl)
			rt.ExpiresAt = &exp
		}

		if err := sandbox.WriteRuntimeState(m.Layout.RuntimeJSONPath(instanceID), rt); err != nil {
			_ = ctrlSrv.Close()
			_ = sandbox.RemoveWithRetry(m.Layout.ControlTokenPath(instanceID))
			if socketPath != "" {
				_ = os.Remove(socketPath)
			}
			_ = daemon.ForceKill()
			_ = daemon.Close()
			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			writeReadyFrame(errorFrame(err))
			return err
		}

		// Release Tier 2 (instance.lock) BEFORE updating ports.json under Tier 1.
		_ = ilock.Release()

		if err := m.updatePortDBIdentityTier1(allocatedPort, instanceID, inst.Name, os.Getpid(), selfStartNS, daemon.PID(), daemon.CreateTimeNS()); err != nil {
			logf("warning: failed to update ports.json DB PID: %v", err)
		}

		writeReadyFrame(ReadinessFrame{OK: true, Runtime: rt})
		logf("instance ready port=%d db_pid=%d ctrl=%s:%s", rt.Port, rt.DBPID, rt.ControlNetwork, rt.ControlEndpoint)
		booted = true
		break
	}

	if !booted {
		disarmCancelPipe()
		err := sandbox.NewExitError(sandbox.ExitRuntime, "exhausted port allocation attempts", nil)
		writeReadyFrame(errorFrame(err))
		return err
	}

	// Steady-state supervision loop (holds NO locks while idle).
	defer func() {
		_ = ctrlSrv.Close()
		_ = sandbox.RemoveWithRetry(m.Layout.ControlTokenPath(instanceID))
		if socketPath != "" {
			_ = os.Remove(socketPath)
		}
	}()

	var ttlCh <-chan time.Time
	var ttlTimer *time.Timer
	if ttl := parseOptionalDuration(inst.TTL); ttl > 0 {
		ttlTimer = time.NewTimer(ttl)
		defer ttlTimer.Stop()
		ttlCh = ttlTimer.C
	}

	idleTTL := parseOptionalDuration(inst.IdleTTL)
	var (
		idleTicker   *time.Ticker
		idleTickCh   <-chan time.Time
		idlePollRes  = make(chan idleSample, 1)
		idleInFlight bool
		haveBaseline bool
		prevQ        int64
		prevPollTime time.Time
		idleSince    time.Time
	)
	if idleTTL > 0 {
		pollInterval := m.IdlePollInterval
		if pollInterval <= 0 {
			pollInterval = defaultIdlePollInterval
		}
		// Capture initial baseline right as steady state begins.
		baseCtx, baseCancel := context.WithTimeout(ctx, minDuration(pollInterval, 5*time.Second))
		_, q0, berr := m.Hooks.QueryIdleStatus(baseCtx, inst, allocatedPort, socketPath, creds)
		baseCancel()
		if berr == nil {
			haveBaseline = true
			prevQ = q0
			prevPollTime = time.Now()
		}
		idleTicker = time.NewTicker(pollInterval)
		defer idleTicker.Stop()
		idleTickCh = idleTicker.C
	}

	// handleIPCShutdown executes caller-initiated shutdown without touching
	// instance.lock (the caller already holds instance.lock).
	handleIPCShutdown := func(req ipcShutdownReq) error {
		logf("IPC shutdown received fast=%v force=%v", req.Fast, req.Force)
		grace := m.shutdownGraceFor(req.Fast, req.Force)
		shutErr := m.shutdownDaemon(daemon, inst, allocatedPort, socketPath, creds, req.Fast, req.Force, grace)
		if shutErr != nil {
			req.replyCh <- shutErr
			return shutErr
		}
		_ = daemon.Close()
		_ = sandbox.RemoveWithRetry(m.Layout.ControlTokenPath(instanceID))
		if socketPath != "" {
			_ = os.Remove(socketPath)
		}
		req.replyCh <- nil
		// Wait for handleConn to flush the JSON response before closing server/exiting.
		select {
		case <-req.ackDone:
		case <-time.After(2 * time.Second):
		}
		_ = ctrlSrv.Close()
		logf("IPC shutdown completed cleanly")
		return nil
	}

	// handleAutonomousShutdown acquires instance.lock (yielding if an IPC
	// shutdown arrives first), shuts down the daemon, updates runtime.json,
	// releases instance.lock, and then releases the port under Tier 1.
	handleAutonomousShutdown := func(reason string, crashed bool) error {
		logf("autonomous lifecycle event: %s (crashed=%v)", reason, crashed)

		var ilock *flock.FileLock
		// Avoid recreating a deleted <inst> directory via flock.TryAcquire if
		// instance.json was already removed concurrently.
		if _, statErr := os.Stat(m.Layout.InstanceJSONPath(instanceID)); errors.Is(statErr, os.ErrNotExist) {
			select {
			case req := <-ctrlSrv.shutdownCh:
				return handleIPCShutdown(req)
			default:
			}
			logf("instance.json absent before autonomous %s lock; skipping state write", reason)
		} else {
			var ipcReq *ipcShutdownReq
			var lerr error
			ilock, ipcReq, lerr = acquireInstanceLockOrYieldToIPC(context.Background(), m.Layout.InstanceLockPath(instanceID), ctrlSrv.shutdownCh)
			if ipcReq != nil {
				return handleIPCShutdown(*ipcReq)
			}
			if lerr != nil {
				logf("failed to acquire instance.lock for autonomous %s: %v", reason, lerr)
			}
		}

		// Close IPC listener now that we own instance.lock (or instance is gone).
		_ = ctrlSrv.Close()

		var crashSummary string
		if crashed {
			_ = daemon.Close()
			exitCode, _ := daemon.ExitStatus()
			tail := readLogTail(m.Layout.ErrorLogPath(instanceID), 0, 4096)
			crashSummary = fmt.Sprintf("daemon exited unexpectedly (exit code %d)", exitCode)
			if trimmedTail := strings.TrimSpace(tail); trimmedTail != "" {
				crashSummary = fmt.Sprintf("%s: %s", crashSummary, trimmedTail)
			}
		} else {
			grace := m.ShutdownGrace
			if grace <= 0 {
				grace = defaultShutdownGrace
			}
			_ = m.shutdownDaemon(daemon, inst, allocatedPort, socketPath, creds, true, true, grace)
			_ = daemon.Close()
		}

		finalState := sandbox.StateStopped
		if crashed {
			finalState = sandbox.StateCrashed
		}
		stoppedRT := sandbox.RuntimeState{
			SchemaVersion:    sandbox.StateSchemaVersion,
			State:            finalState,
			Host:             "127.0.0.1",
			Port:             allocatedPort,
			DataDir:          m.Layout.DataDir(instanceID),
			StartedAt:        rt.StartedAt,
			StoppedAt:        time.Now().UTC(),
			LastCrashSummary: crashSummary,
		}
		if ilock != nil {
			if _, statErr := os.Stat(m.Layout.InstanceJSONPath(instanceID)); statErr == nil {
				_ = sandbox.WriteRuntimeState(m.Layout.RuntimeJSONPath(instanceID), stoppedRT)
			}
			_ = ilock.Release()
		}

		// Release port under Tier 1 strictly AFTER releasing Tier 2 instance.lock.
		_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
		logf("autonomous %s completed (state=%s)", reason, finalState)
		return nil
	}

	idleTracker := idleTTLTracker{
		haveBaseline: haveBaseline,
		prevQ:        prevQ,
		prevPollTime: prevPollTime,
		idleSince:    idleSince,
	}

	for {
		select {
		case req := <-ctrlSrv.shutdownCh:
			if err := handleIPCShutdown(req); err == nil {
				return nil
			}
			// Non-forced shutdown failed/timed out; remain alive so caller can
			// inspect or retry with Force.

		case <-daemon.Done():
			return handleAutonomousShutdown("daemon-crash", true)

		case <-ttlCh:
			return handleAutonomousShutdown("ttl-expired", false)

		case <-idleTickCh:
			if idleInFlight {
				continue
			}
			idleInFlight = true
			go func() {
				pCtx, pCancel := context.WithTimeout(ctx, 5*time.Second)
				defer pCancel()
				threads, questions, err := m.Hooks.QueryIdleStatus(pCtx, inst, allocatedPort, socketPath, creds)
				idlePollRes <- idleSample{threads: threads, questions: questions, at: time.Now(), err: err}
			}()

		case sample := <-idlePollRes:
			idleInFlight = false
			if idleTracker.observe(sample, idleTTL) {
				return handleAutonomousShutdown("idle-ttl-expired", false)
			}

		case sig := <-sigCh:
			return handleAutonomousShutdown(fmt.Sprintf("signal-%v", sig), false)

		case <-ctx.Done():
			return handleAutonomousShutdown("context-cancelled", false)
		}
	}
}

type idleSample struct {
	threads   int64
	questions int64
	at        time.Time
	err       error
}

type idleTTLTracker struct {
	haveBaseline bool
	prevQ        int64
	prevPollTime time.Time
	idleSince    time.Time
}

func (t *idleTTLTracker) observe(sample idleSample, idleTTL time.Duration) bool {
	if sample.err != nil {
		t.idleSince = time.Time{}
		t.haveBaseline = false
		return false
	}
	if !t.haveBaseline {
		t.haveBaseline = true
		t.prevQ = sample.questions
		t.prevPollTime = sample.at
		return false
	}
	deltaQ := sample.questions - t.prevQ
	t.prevQ = sample.questions
	if sample.threads <= 1 && deltaQ >= 0 && deltaQ <= 1 {
		if t.idleSince.IsZero() {
			t.idleSince = t.prevPollTime
		}
		if sample.at.Sub(t.idleSince) >= idleTTL {
			return true
		}
	} else {
		t.idleSince = time.Time{}
	}
	t.prevPollTime = sample.at
	return false
}

// RunEphemeral runs a foreground/ephemeral sandbox (Mode A) with native OS
// containment (Windows Job Object, Linux locked-thread Pdeathsig, macOS
// watch-first __watch sidecar), invokes onReady once verified healthy, and
// shuts down cleanly when onReady returns or ctx is cancelled.
func (m *Manager) RunEphemeral(ctx context.Context, inst sandbox.Instance, onReady func(sandbox.RuntimeState) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Hooks == nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "supervisor hooks not configured", nil)
	}
	if inst.ID == "" {
		return sandbox.NewExitError(sandbox.ExitUsage, "instance ID is empty", nil)
	}
	return m.runEphemeralOS(ctx, inst, onReady)
}

func (m *Manager) runEphemeralDirect(ctx context.Context, inst sandbox.Instance, onReady func(sandbox.RuntimeState) error) error {
	if inst.MinFreeRAMMB > 0 {
		if err := checkMinFreeRAM(inst.MinFreeRAMMB); err != nil {
			return err
		}
	}

	bootTimeout := parseDurationOrDefault(inst.BootTimeout, defaultBootTimeout)
	bootCtx, cancelBoot := context.WithTimeout(ctx, bootTimeout)
	defer cancelBoot()

	selfInfo, _ := procinfo.Inspect(os.Getpid())
	selfStartNS := selfInfo.CreateTimeNS

	var (
		creds         sandbox.Credentials
		allocatedPort int
		socketPath    string
		daemon        containedDaemon
		rt            sandbox.RuntimeState
		excludedPorts []int
		booted        bool
	)

	for attempt := 1; attempt <= maxBootAttempts; attempt++ {
		if err := bootCtx.Err(); err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, "ephemeral boot cancelled", err)
		}

		allocRes, err := m.allocatePortTier1(bootCtx, port.AllocateRequest{
			InstanceID:        inst.ID,
			InstanceName:      inst.Name,
			SupervisorPID:     os.Getpid(),
			SupervisorStartNS: selfStartNS,
			PinnedPort:        inst.PinnedPort,
			PreferredPort:     inst.LastPort,
			Exclude:           excludedPorts,
		})
		if err != nil {
			return err
		}
		allocatedPort = allocRes.Port

		ilock, err := flock.Acquire(bootCtx, m.Layout.InstanceLockPath(inst.ID))
		if err != nil {
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, inst.ID, os.Getpid())
			return err
		}
		_ = ilock.WriteHolderInfo(os.Getpid())

		if m.ReconcileIntent != nil {
			if err := m.ReconcileIntent(m.Layout.InstanceDir(inst.ID)); err != nil {
				_ = ilock.Release()
				_ = m.releasePortForSupervisor(context.Background(), allocatedPort, inst.ID, os.Getpid())
				return err
			}
		}

		creds, err = sandbox.ReadCredentials(m.Layout.CredentialsPath(inst.ID))
		if err != nil {
			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, inst.ID, os.Getpid())
			return err
		}

		var errLogOffset int64
		var readyErr error
		daemon, socketPath, errLogOffset, readyErr, err = m.launchAndWaitDaemon(bootCtx, inst, creds, allocatedPort, nil, attempt)
		if err != nil {
			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, inst.ID, os.Getpid())
			return err
		}

		if readyErr != nil {
			if !isDoneClosed(daemon.Done()) {
				_ = daemon.ForceKill()
			}
			_ = daemon.Close()
			if socketPath != "" {
				_ = os.Remove(socketPath)
			}
			exitCode, _ := daemon.ExitStatus()
			tail := readLogTail(m.Layout.ErrorLogPath(inst.ID), errLogOffset, maxErrorLogTailBytes)

			if bootCtx.Err() != nil {
				_ = ilock.Release()
				_ = m.releasePortForSupervisor(context.Background(), allocatedPort, inst.ID, os.Getpid())
				return sandbox.NewExitError(sandbox.ExitRuntime, "ephemeral boot cancelled", bootCtx.Err())
			}

			diag := m.Hooks.ClassifyStartupError(inst.Engine, exitCode, tail)
			bindConflict := port.IsBindConflictError(tail) || (diag != nil && diag.Retryable)
			if bindConflict && inst.PinnedPort == 0 && attempt < maxBootAttempts {
				_ = ilock.Release()
				_ = m.releasePortForSupervisor(context.Background(), allocatedPort, inst.ID, os.Getpid())
				excludedPorts = append(excludedPorts, allocatedPort)
				continue
			}

			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, inst.ID, os.Getpid())
			return formatStartupFailure(readyErr, diag, exitCode, tail)
		}

		if !inst.Bootstrapped || inst.LastPort != allocatedPort {
			inst.Bootstrapped = true
			inst.LastPort = allocatedPort
			inst.UpdatedAt = time.Now().UTC()
			if err := sandbox.WriteInstance(m.Layout.InstanceJSONPath(inst.ID), inst); err != nil {
				_ = daemon.ForceKill()
				_ = daemon.Close()
				if socketPath != "" {
					_ = os.Remove(socketPath)
				}
				_ = ilock.Release()
				_ = m.releasePortForSupervisor(context.Background(), allocatedPort, inst.ID, os.Getpid())
				return err
			}
		}

		rt = sandbox.RuntimeState{
			SchemaVersion:       sandbox.StateSchemaVersion,
			State:               sandbox.StateRunning,
			Host:                "127.0.0.1",
			Port:                allocatedPort,
			Socket:              socketPath,
			DBPID:               daemon.PID(),
			DBCreateTimeNS:      daemon.CreateTimeNS(),
			SupervisorPID:       os.Getpid(),
			SupervisorStartNS:   selfStartNS,
			DataDir:             m.Layout.DataDir(inst.ID),
			StartedAt:           time.Now().UTC(),
			PortFallbackWarning: allocRes.FallbackWarning,
		}
		if err := sandbox.WriteRuntimeState(m.Layout.RuntimeJSONPath(inst.ID), rt); err != nil {
			_ = daemon.ForceKill()
			_ = daemon.Close()
			if socketPath != "" {
				_ = os.Remove(socketPath)
			}
			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, inst.ID, os.Getpid())
			return err
		}

		_ = ilock.Release()
		_ = m.updatePortDBIdentityTier1(allocatedPort, inst.ID, inst.Name, os.Getpid(), selfStartNS, daemon.PID(), daemon.CreateTimeNS())
		booted = true
		break
	}

	if !booted {
		return sandbox.NewExitError(sandbox.ExitRuntime, "exhausted port allocation attempts", nil)
	}

	defer func() {
		grace := m.ShutdownGrace
		if grace <= 0 {
			grace = defaultShutdownGrace
		}
		if !isDoneClosed(daemon.Done()) {
			_ = m.shutdownDaemon(daemon, inst, allocatedPort, socketPath, creds, true, true, grace)
		}
		_ = daemon.Close()
		if socketPath != "" {
			_ = os.Remove(socketPath)
		}
		if inst.Ephemeral {
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, inst.ID, os.Getpid())
			_ = sandbox.RemoveAllWithRetry(m.Layout.InstanceDir(inst.ID))
			return
		}
		if _, statErr := os.Stat(m.Layout.InstanceJSONPath(inst.ID)); statErr == nil {
			if ilock, err := flock.Acquire(context.Background(), m.Layout.InstanceLockPath(inst.ID)); err == nil {
				if _, reStatErr := os.Stat(m.Layout.InstanceJSONPath(inst.ID)); reStatErr == nil {
					stoppedRT := sandbox.RuntimeState{
						SchemaVersion: sandbox.StateSchemaVersion,
						State:         sandbox.StateStopped,
						Host:          "127.0.0.1",
						Port:          allocatedPort,
						DataDir:       m.Layout.DataDir(inst.ID),
						StartedAt:     rt.StartedAt,
						StoppedAt:     time.Now().UTC(),
					}
					_ = sandbox.WriteRuntimeState(m.Layout.RuntimeJSONPath(inst.ID), stoppedRT)
				}
				_ = ilock.Release()
			}
		}
		_ = m.releasePortForSupervisor(context.Background(), allocatedPort, inst.ID, os.Getpid())
	}()

	if onReady != nil {
		return onReady(rt)
	}
	<-ctx.Done()
	return ctx.Err()
}

// RunWatchdogLoop executes the watch-first Mode A sidecar (used on macOS).
// It spawns and owns the database daemon directly while monitoring os.Stdin
// for EOF from the parent CLI; whenever stdin closes (normal teardown or
// parent SIGKILL), it shuts down the daemon cleanly (escalating to SIGKILL
// after grace), releases its port, and removes ephemeral instance directories.
func (m *Manager) RunWatchdogLoop(ctx context.Context, instanceID string, preferredPort int) error {
	return m.runWatchdogLoopIO(ctx, instanceID, preferredPort, os.Stdin, os.Stdout)
}

func (m *Manager) runWatchdogLoopIO(ctx context.Context, instanceID string, preferredPort int, stdin io.Reader, stdout io.WriteCloser) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Hooks == nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "supervisor hooks not configured", nil)
	}

	logf, closeLog := m.openSupervisorLogger(instanceID)
	defer closeLog()
	logf("watchdog started pid=%d instance=%s", os.Getpid(), instanceID)

	var frameOnce sync.Once
	writeReadyFrame := func(frame ReadinessFrame) {
		frameOnce.Do(func() {
			if stdout == nil {
				return
			}
			b, err := json.Marshal(frame)
			if err != nil {
				b = []byte(`{"ok":false,"error":"marshal readiness frame failed","exit_code":1}`)
			}
			b = append(b, '\n')
			_, _ = stdout.Write(b)
			_ = stdout.Close()
		})
	}

	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()

	// Unlike Mode B, stdin EOF remains armed for the entire watchdog lifetime.
	if stdin != nil {
		go func() {
			buf := make([]byte, 64)
			for {
				_, err := stdin.Read(buf)
				if err != nil {
					logf("watchdog parent stdin closed; initiating teardown")
					cancelWatch()
					return
				}
			}
		}()
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case sig := <-sigCh:
			logf("watchdog received signal %v; initiating teardown", sig)
			cancelWatch()
		case <-watchCtx.Done():
		}
	}()

	inst, err := sandbox.ReadInstance(m.Layout.InstanceJSONPath(instanceID))
	if err != nil {
		writeReadyFrame(errorFrame(err))
		return err
	}
	if inst.MinFreeRAMMB > 0 {
		if err := checkMinFreeRAM(inst.MinFreeRAMMB); err != nil {
			writeReadyFrame(errorFrame(err))
			return err
		}
	}

	selfInfo, _ := procinfo.Inspect(os.Getpid())
	selfStartNS := selfInfo.CreateTimeNS

	bootTimeout := parseDurationOrDefault(inst.BootTimeout, defaultBootTimeout)
	bootCtx, cancelBoot := context.WithTimeout(watchCtx, bootTimeout)
	defer cancelBoot()

	var (
		creds         sandbox.Credentials
		allocatedPort int
		socketPath    string
		daemon        containedDaemon
		rt            sandbox.RuntimeState
		excludedPorts []int
		booted        bool
	)

	for attempt := 1; attempt <= maxBootAttempts; attempt++ {
		if err := bootCtx.Err(); err != nil {
			writeReadyFrame(errorFrame(sandbox.NewExitError(sandbox.ExitRuntime, "watchdog boot cancelled", err)))
			return err
		}

		effPreferred := preferredPort
		if effPreferred <= 0 && inst.LastPort > 0 {
			effPreferred = inst.LastPort
		}
		allocRes, err := m.allocatePortTier1(bootCtx, port.AllocateRequest{
			InstanceID:        inst.ID,
			InstanceName:      inst.Name,
			SupervisorPID:     os.Getpid(),
			SupervisorStartNS: selfStartNS,
			PinnedPort:        inst.PinnedPort,
			PreferredPort:     effPreferred,
			Exclude:           excludedPorts,
		})
		if err != nil {
			writeReadyFrame(errorFrame(err))
			return err
		}
		allocatedPort = allocRes.Port

		ilock, err := flock.Acquire(bootCtx, m.Layout.InstanceLockPath(instanceID))
		if err != nil {
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			writeReadyFrame(errorFrame(err))
			return err
		}
		_ = ilock.WriteHolderInfo(os.Getpid())

		if m.ReconcileIntent != nil {
			if err := m.ReconcileIntent(m.Layout.InstanceDir(instanceID)); err != nil {
				_ = ilock.Release()
				_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
				writeReadyFrame(errorFrame(err))
				return err
			}
		}

		creds, err = sandbox.ReadCredentials(m.Layout.CredentialsPath(instanceID))
		if err != nil {
			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			writeReadyFrame(errorFrame(err))
			return err
		}

		var errLogOffset int64
		var readyErr error
		daemon, socketPath, errLogOffset, readyErr, err = m.launchAndWaitDaemon(bootCtx, inst, creds, allocatedPort, logf, attempt)
		if err != nil {
			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			writeReadyFrame(errorFrame(err))
			return err
		}

		if readyErr != nil {
			if !isDoneClosed(daemon.Done()) {
				_ = daemon.ForceKill()
			}
			_ = daemon.Close()
			if socketPath != "" {
				_ = os.Remove(socketPath)
			}
			exitCode, _ := daemon.ExitStatus()
			tail := readLogTail(m.Layout.ErrorLogPath(instanceID), errLogOffset, maxErrorLogTailBytes)

			if bootCtx.Err() != nil {
				_ = ilock.Release()
				_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
				writeReadyFrame(errorFrame(sandbox.NewExitError(sandbox.ExitRuntime, "watchdog boot cancelled", bootCtx.Err())))
				return bootCtx.Err()
			}

			diag := m.Hooks.ClassifyStartupError(inst.Engine, exitCode, tail)
			bindConflict := port.IsBindConflictError(tail) || (diag != nil && diag.Retryable)
			if bindConflict && inst.PinnedPort == 0 && attempt < maxBootAttempts {
				_ = ilock.Release()
				_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
				excludedPorts = append(excludedPorts, allocatedPort)
				continue
			}

			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			finalErr := formatStartupFailure(readyErr, diag, exitCode, tail)
			writeReadyFrame(errorFrame(finalErr))
			return finalErr
		}

		if !inst.Bootstrapped || inst.LastPort != allocatedPort {
			inst.Bootstrapped = true
			inst.LastPort = allocatedPort
			inst.UpdatedAt = time.Now().UTC()
			_ = sandbox.WriteInstance(m.Layout.InstanceJSONPath(instanceID), inst)
		}

		rt = sandbox.RuntimeState{
			SchemaVersion:       sandbox.StateSchemaVersion,
			State:               sandbox.StateRunning,
			Host:                "127.0.0.1",
			Port:                allocatedPort,
			Socket:              socketPath,
			DBPID:               daemon.PID(),
			DBCreateTimeNS:      daemon.CreateTimeNS(),
			SupervisorPID:       os.Getpid(),
			SupervisorStartNS:   selfStartNS,
			DataDir:             m.Layout.DataDir(instanceID),
			StartedAt:           time.Now().UTC(),
			PortFallbackWarning: allocRes.FallbackWarning,
		}
		if err := sandbox.WriteRuntimeState(m.Layout.RuntimeJSONPath(instanceID), rt); err != nil {
			_ = daemon.ForceKill()
			_ = daemon.Close()
			if socketPath != "" {
				_ = os.Remove(socketPath)
			}
			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			writeReadyFrame(errorFrame(err))
			return err
		}

		_ = ilock.Release()
		_ = m.updatePortDBIdentityTier1(allocatedPort, instanceID, inst.Name, os.Getpid(), selfStartNS, daemon.PID(), daemon.CreateTimeNS())
		writeReadyFrame(ReadinessFrame{OK: true, Runtime: rt})
		booted = true
		break
	}

	if !booted {
		err := sandbox.NewExitError(sandbox.ExitRuntime, "exhausted port allocation attempts", nil)
		writeReadyFrame(errorFrame(err))
		return err
	}

	select {
	case <-watchCtx.Done():
	case <-daemon.Done():
	}

	grace := m.ShutdownGrace
	if grace <= 0 || grace > defaultWatchGrace {
		grace = defaultWatchGrace
	}
	if !isDoneClosed(daemon.Done()) {
		_ = m.shutdownDaemon(daemon, inst, allocatedPort, socketPath, creds, true, true, grace)
	}
	_ = daemon.Close()
	if socketPath != "" {
		_ = os.Remove(socketPath)
	}
	_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())

	if inst.Ephemeral {
		closeLog()
		_ = sandbox.RemoveAllWithRetry(m.Layout.InstanceDir(instanceID))
	} else if _, statErr := os.Stat(m.Layout.InstanceJSONPath(instanceID)); statErr == nil {
		if ilock, err := flock.Acquire(context.Background(), m.Layout.InstanceLockPath(instanceID)); err == nil {
			if _, reStatErr := os.Stat(m.Layout.InstanceJSONPath(instanceID)); reStatErr == nil {
				stoppedRT := sandbox.RuntimeState{
					SchemaVersion: sandbox.StateSchemaVersion,
					State:         sandbox.StateStopped,
					Host:          "127.0.0.1",
					Port:          allocatedPort,
					DataDir:       m.Layout.DataDir(instanceID),
					StartedAt:     rt.StartedAt,
					StoppedAt:     time.Now().UTC(),
				}
				_ = sandbox.WriteRuntimeState(m.Layout.RuntimeJSONPath(instanceID), stoppedRT)
			}
			_ = ilock.Release()
		}
	}
	return nil
}

// Stop shuts down a running or orphaned sandbox cleanly. Callers MUST already
// hold Tier 2 instance.lock; Stop never acquires global.lock (callers should
// call ReleasePort after releasing instance.lock).
func (m *Manager) Stop(ctx context.Context, inst sandbox.Instance, opts StopOpts) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Hooks == nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "supervisor hooks not configured", nil)
	}
	if inst.ID == "" {
		return sandbox.NewExitError(sandbox.ExitUsage, "instance ID is empty", nil)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		if !opts.Fast {
			timeout = defaultQuiesceGrace + 5*time.Second
		} else {
			timeout = defaultStopTimeout
		}
	}
	stopCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rtPath := m.Layout.RuntimeJSONPath(inst.ID)
	rt, err := sandbox.ReadRuntimeState(rtPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	supAlive := rt.SupervisorPID > 0 && procinfo.IsAlive(rt.SupervisorPID, rt.SupervisorStartNS)
	dbAlive := rt.DBPID > 0 && procinfo.IsAlive(rt.DBPID, rt.DBCreateTimeNS)

	if !supAlive && !dbAlive {
		m.cleanupRuntimeFiles(inst.ID, rt)
		if rt.State != sandbox.StateStopped {
			return m.writeStoppedRuntime(rtPath, inst.ID, rt)
		}
		return nil
	}

	expectedExes := m.Hooks.ExpectedExeNames(inst.Engine)

	// Path 1: Supervisor is alive — route shutdown through authenticated IPC.
	if supAlive && rt.ControlNetwork != "" && rt.ControlEndpoint != "" {
		token, tokErr := sandbox.ReadControlToken(m.Layout.ControlTokenPath(inst.ID))
		if tokErr == nil && token != "" {
			ipcErr := sendControlShutdown(stopCtx, rt.ControlNetwork, rt.ControlEndpoint, token, opts.Fast, opts.Force)
			if ipcErr == nil {
				waitPIDExit(stopCtx, rt.SupervisorPID, rt.SupervisorStartNS)
				if rt.DBPID > 0 {
					waitPIDExit(stopCtx, rt.DBPID, rt.DBCreateTimeNS)
				}
				m.cleanupRuntimeFiles(inst.ID, rt)
				return m.writeStoppedRuntime(rtPath, inst.ID, rt)
			}
			// IPC failed or timed out; fall through only if Force is set.
			if !opts.Force {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("supervisor shutdown for %q failed", inst.Name), ipcErr)
			}
		} else if !opts.Force {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("read control token for %q", inst.Name), tokErr)
		}

		// Re-check liveness before escalating to Force fallback.
		postKillCtx, pkCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer pkCancel()

		dbAlive = rt.DBPID > 0 && procinfo.IsAlive(rt.DBPID, rt.DBCreateTimeNS)
		supAlive = rt.SupervisorPID > 0 && procinfo.IsAlive(rt.SupervisorPID, rt.SupervisorStartNS)
		if dbAlive {
			if err := procinfo.VerifyTier2ForceKill(rt, expectedExes, m.Layout.DataDir(inst.ID)); err != nil {
				return err
			}
			if err := forceKillPID(rt.DBPID); err != nil {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("force-kill database PID %d", rt.DBPID), err)
			}
			if !waitPIDExit(postKillCtx, rt.DBPID, rt.DBCreateTimeNS) {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("database PID %d remained alive after force-kill", rt.DBPID), nil)
			}
		}
		if supAlive {
			m.verifyAndKillSupervisor(postKillCtx, rt.SupervisorPID, rt.SupervisorStartNS)
		}
		m.cleanupRuntimeFiles(inst.ID, rt)
		return m.writeStoppedRuntime(rtPath, inst.ID, rt)
	}

	// Path 2: Supervisor is dead (or has no IPC), but DB PID is still alive.
	// Enforce Two-Tier Ownership Verification before touching the process.
	if dbAlive {
		tier1Err := procinfo.VerifyTier1PreSQL(rt, expectedExes)
		if tier1Err == nil {
			creds, credErr := sandbox.ReadCredentials(m.Layout.CredentialsPath(inst.ID))
			if credErr == nil {
				verifyLimit := minDuration(timeout/2, 5*time.Second)
				if verifyLimit <= 0 {
					verifyLimit = timeout
				}
				verifyCtx, vCancel := context.WithTimeout(stopCtx, verifyLimit)
				verifyErr := m.Hooks.WaitAndVerifyReady(verifyCtx, inst, rt.Port, rt.Socket, creds)
				vCancel()
				if verifyErr == nil {
					shutErr := m.Hooks.QuiesceAndShutdown(stopCtx, inst, rt.Port, rt.Socket, creds, opts.Fast)
					if shutErr == nil && waitPIDExit(stopCtx, rt.DBPID, rt.DBCreateTimeNS) {
						m.cleanupRuntimeFiles(inst.ID, rt)
						return m.writeStoppedRuntime(rtPath, inst.ID, rt)
					}
					if !opts.Force {
						if shutErr != nil {
							return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("SQL shutdown for orphaned %q failed", inst.Name), shutErr)
						}
						return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("database PID %d did not exit within %s", rt.DBPID, timeout), context.DeadlineExceeded)
					}
				} else if !opts.Force {
					var ee *sandbox.ExitError
					if errors.As(verifyErr, &ee) {
						return ee
					}
					return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing SQL shutdown: in-DB ownership verification failed for %q", inst.Name), verifyErr)
				}
			} else if !opts.Force {
				return credErr
			}
		} else if !opts.Force {
			return tier1Err
		}

		// Force fallback: strictly require Tier-2 verification (fails closed with ExitRefusal).
		if err := procinfo.VerifyTier2ForceKill(rt, expectedExes, m.Layout.DataDir(inst.ID)); err != nil {
			return err
		}
		if err := forceKillPID(rt.DBPID); err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("force-kill database PID %d", rt.DBPID), err)
		}
		postKillCtx, pkCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer pkCancel()
		if !waitPIDExit(postKillCtx, rt.DBPID, rt.DBCreateTimeNS) {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("database PID %d remained alive after force-kill", rt.DBPID), nil)
		}
	}

	if supAlive && opts.Force {
		postKillCtx, pkCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer pkCancel()
		m.verifyAndKillSupervisor(postKillCtx, rt.SupervisorPID, rt.SupervisorStartNS)
	}

	m.cleanupRuntimeFiles(inst.ID, rt)
	return m.writeStoppedRuntime(rtPath, inst.ID, rt)
}

// Status reconciles runtime.json against live OS process inspection without
// mutating on-disk state.
func (m *Manager) Status(_ context.Context, inst sandbox.Instance) (sandbox.RuntimeState, error) {
	if inst.ID == "" {
		return sandbox.RuntimeState{State: sandbox.StateAbsent}, nil
	}
	rt, err := sandbox.ReadRuntimeState(m.Layout.RuntimeJSONPath(inst.ID))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if _, stErr := os.Stat(m.Layout.InstanceJSONPath(inst.ID)); errors.Is(stErr, os.ErrNotExist) {
				return sandbox.RuntimeState{State: sandbox.StateAbsent}, nil
			}
			return sandbox.RuntimeState{
				SchemaVersion: sandbox.StateSchemaVersion,
				State:         sandbox.StateStopped,
				Host:          "127.0.0.1",
				Port:          inst.LastPort,
				DataDir:       m.Layout.DataDir(inst.ID),
			}, nil
		}
		return sandbox.RuntimeState{}, err
	}

	switch rt.State {
	case sandbox.StateRunning:
		if rt.DBPID > 0 && procinfo.IsAlive(rt.DBPID, rt.DBCreateTimeNS) {
			return rt, nil
		}
		rt.State = sandbox.StateCrashed
		if rt.LastCrashSummary == "" {
			if tail := strings.TrimSpace(readLogTail(m.Layout.ErrorLogPath(inst.ID), 0, 2048)); tail != "" {
				rt.LastCrashSummary = tail
			}
		}
		return rt, nil
	case sandbox.StateCrashed:
		return rt, nil
	default:
		rt.State = sandbox.StateStopped
		return rt, nil
	}
}

// ReleasePort removes portNum for instanceID from ports.json under Tier 1
// global.lock. Callers MUST NOT hold Tier 2 instance.lock when calling this.
func (m *Manager) ReleasePort(ctx context.Context, portNum int, instanceID string) error {
	if portNum <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	glock, err := flock.Acquire(ctx, m.Layout.GlobalLockPath())
	if err != nil {
		return err
	}
	defer func() { _ = glock.Release() }()
	_ = glock.WriteHolderInfo(os.Getpid())

	reg, err := readOrInitPortsRegistry(m.Layout.PortsPath())
	if err != nil {
		return err
	}
	port.Release(&reg, portNum, instanceID)
	return sandbox.WritePortsRegistry(m.Layout.PortsPath(), reg)
}

func (m *Manager) releasePortForSupervisor(ctx context.Context, portNum int, instanceID string, supervisorPID int) error {
	if portNum <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	glock, err := flock.Acquire(ctx, m.Layout.GlobalLockPath())
	if err != nil {
		return err
	}
	defer func() { _ = glock.Release() }()
	_ = glock.WriteHolderInfo(os.Getpid())

	reg, err := readOrInitPortsRegistry(m.Layout.PortsPath())
	if err != nil {
		return err
	}
	port.ReleaseForSupervisor(&reg, portNum, instanceID, supervisorPID)
	return sandbox.WritePortsRegistry(m.Layout.PortsPath(), reg)
}

func (m *Manager) cleanupRuntimeFiles(instanceID string, rt sandbox.RuntimeState) {
	if rt.Socket != "" {
		_ = os.Remove(rt.Socket)
	}
	if rt.ControlNetwork == "unix" && rt.ControlEndpoint != "" {
		_ = os.Remove(rt.ControlEndpoint)
	}
	_ = sandbox.RemoveWithRetry(m.Layout.ControlTokenPath(instanceID))
}

func (m *Manager) verifyAndKillSupervisor(ctx context.Context, pid int, startNS int64) {
	if pid <= 0 || pid == os.Getpid() || startNS <= 0 {
		return
	}
	exe, err := m.executablePath()
	if err != nil || exe == "" {
		return
	}
	info, err := procinfo.Inspect(pid)
	if err != nil || !info.Alive {
		return
	}
	if !procinfo.IsAlive(pid, startNS) {
		return
	}
	if !exeBaseMatches(info.ExeBase, filepath.Base(exe)) {
		return
	}
	_ = forceKillPID(pid)
	waitPIDExit(ctx, pid, startNS)
}

func exeBaseMatches(actual, expected string) bool {
	norm := func(s string) string {
		s = strings.TrimSpace(s)
		s = strings.TrimSuffix(s, " (deleted)")
		if s == "" {
			return ""
		}
		base := filepath.Base(s)
		if runtime.GOOS == "windows" {
			base = strings.ToLower(base)
			base = strings.TrimSuffix(base, ".exe")
		}
		return base
	}
	a := norm(actual)
	e := norm(expected)
	return a != "" && e != "" && a == e
}

func (m *Manager) allocatePortTier1(ctx context.Context, req port.AllocateRequest) (port.AllocateResult, error) {
	glock, err := flock.Acquire(ctx, m.Layout.GlobalLockPath())
	if err != nil {
		return port.AllocateResult{}, err
	}
	defer func() { _ = glock.Release() }()
	_ = glock.WriteHolderInfo(os.Getpid())

	reg, err := readOrInitPortsRegistry(m.Layout.PortsPath())
	if err != nil {
		return port.AllocateResult{}, err
	}
	res, err := port.Allocate(&reg, req)
	if err != nil {
		return port.AllocateResult{}, err
	}
	if err := sandbox.WritePortsRegistry(m.Layout.PortsPath(), reg); err != nil {
		return port.AllocateResult{}, err
	}
	return res, nil
}

func (m *Manager) updatePortDBIdentityTier1(portNum int, instanceID, instanceName string, supPID int, supStartNS int64, dbPID int, dbStartNS int64) error {
	glock, err := flock.Acquire(context.Background(), m.Layout.GlobalLockPath())
	if err != nil {
		return err
	}
	defer func() { _ = glock.Release() }()
	_ = glock.WriteHolderInfo(os.Getpid())

	reg, err := readOrInitPortsRegistry(m.Layout.PortsPath())
	if err != nil {
		return err
	}
	res, ok := reg.Ports[portNum]
	if !ok || (res.InstanceID == instanceID && (res.SupervisorPID == 0 || res.SupervisorPID == supPID)) {
		res.Port = portNum
		res.InstanceID = instanceID
		res.InstanceName = instanceName
		res.SupervisorPID = supPID
		res.SupervisorStartNS = supStartNS
		res.DBPID = dbPID
		res.DBCreateTimeNS = dbStartNS
		if res.ReservedAt.IsZero() {
			res.ReservedAt = time.Now().UTC()
		}
		reg.Ports[portNum] = res
	}
	return sandbox.WritePortsRegistry(m.Layout.PortsPath(), reg)
}

func readOrInitPortsRegistry(path string) (sandbox.PortsRegistry, error) {
	reg, err := sandbox.ReadPortsRegistry(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sandbox.PortsRegistry{
				SchemaVersion: sandbox.StateSchemaVersion,
				Ports:         make(map[int]sandbox.PortReservation),
			}, nil
		}
		return sandbox.PortsRegistry{}, err
	}
	if reg.Ports == nil {
		reg.Ports = make(map[int]sandbox.PortReservation)
	}
	return reg, nil
}

func (m *Manager) checkAlreadyRunning(instanceID string) (sandbox.RuntimeState, bool) {
	rt, err := sandbox.ReadRuntimeState(m.Layout.RuntimeJSONPath(instanceID))
	if err != nil || rt.State != sandbox.StateRunning {
		return sandbox.RuntimeState{}, false
	}
	if rt.DBPID > 0 && procinfo.IsAlive(rt.DBPID, rt.DBCreateTimeNS) {
		return rt, true
	}
	return sandbox.RuntimeState{}, false
}

// launchAndWaitDaemon writes owner-only bootstrap.sql/init.sql with guaranteed
// defer cleanup on both success and failure, launches the contained daemon,
// and waits for readiness.
func (m *Manager) launchAndWaitDaemon(
	ctx context.Context,
	inst sandbox.Instance,
	creds sandbox.Credentials,
	allocatedPort int,
	logf func(string, ...any),
	attempt int,
) (daemon containedDaemon, socketPath string, errLogOffset int64, readyErr error, setupErr error) {
	initSQLPath, err := m.writeInitSQL(inst, creds)
	if err != nil {
		return nil, "", 0, nil, err
	}
	defer func() {
		_ = sandbox.RemoveWithRetry(initSQLPath)
	}()

	socketPath, err = m.Layout.SocketPath(inst.ID)
	if err != nil {
		return nil, "", 0, nil, err
	}
	if socketPath != "" {
		_ = os.Remove(socketPath)
	}

	errLogPath := m.Layout.ErrorLogPath(inst.ID)
	if err := sandbox.EnsureOwnerOnlyDir(filepath.Dir(errLogPath)); err != nil {
		return nil, "", 0, nil, sandbox.NewExitError(sandbox.ExitStateIO, "prepare logs directory", err)
	}
	if err := sandbox.EnsureOwnerOnlyDir(m.Layout.TmpDir(inst.ID)); err != nil {
		return nil, "", 0, nil, sandbox.NewExitError(sandbox.ExitStateIO, "prepare tmp directory", err)
	}
	errLogOffset = fileSizeOrZero(errLogPath)

	bin, args, err := m.Hooks.BuildStartArgs(inst, allocatedPort, socketPath, initSQLPath)
	if err != nil {
		return nil, "", 0, nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, "", 0, nil, sandbox.NewExitError(sandbox.ExitRuntime, "startup cancelled before spawn", err)
	}

	daemon, err = spawnContainedDaemon(spawnConfig{
		Bin:          bin,
		Args:         args,
		ErrorLogPath: errLogPath,
		CPUs:         inst.CPUs,
		ExtraEnv:     m.ExtraEnv,
	})
	if err != nil {
		return nil, "", 0, nil, sandbox.NewExitError(sandbox.ExitRuntime, "spawn contained database daemon", err)
	}
	if logf != nil {
		logf("attempt=%d spawned daemon pid=%d port=%d", attempt, daemon.PID(), allocatedPort)
	}

	readyErr = m.waitDaemonReady(ctx, daemon, inst, allocatedPort, socketPath, creds)
	return daemon, socketPath, errLogOffset, readyErr, nil
}

func (m *Manager) writeInitSQL(inst sandbox.Instance, creds sandbox.Credentials) (string, error) {
	var (
		name    string
		sqlText string
		err     error
	)
	if !inst.Bootstrapped {
		name = "bootstrap.sql"
		sqlText, err = m.Hooks.GenerateBootstrapSQL(inst, creds)
	} else {
		name = "init.sql"
		sqlText, err = m.Hooks.GeneratePerBootInitSQL(inst, creds)
	}
	if err != nil {
		return "", err
	}
	path := filepath.Join(m.Layout.InstanceDir(inst.ID), name)
	if err := sandbox.AtomicWriteOwnerFile(path, []byte(sqlText)); err != nil {
		return "", sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("write %s", name), err)
	}
	return path, nil
}

func (m *Manager) waitDaemonReady(ctx context.Context, daemon containedDaemon, inst sandbox.Instance, portNum int, socketPath string, creds sandbox.Credentials) error {
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		select {
		case <-daemon.Done():
			cancel()
		case <-waitCtx.Done():
		}
	}()

	err := m.Hooks.WaitAndVerifyReady(waitCtx, inst, portNum, socketPath, creds)
	if err != nil {
		return err
	}
	if isDoneClosed(daemon.Done()) {
		return errors.New("database daemon exited immediately after readiness check")
	}
	return nil
}

func (m *Manager) shutdownDaemon(daemon containedDaemon, inst sandbox.Instance, portNum int, socketPath string, creds sandbox.Credentials, fast, forceEscalate bool, grace time.Duration) error {
	if isDoneClosed(daemon.Done()) {
		return nil
	}
	if grace <= 0 {
		grace = defaultShutdownGrace
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()

	// Issue SQL quiesce/shutdown in parallel with waiting for exit so a daemon
	// that closes its connection mid-SHUTDOWN completes without blocking.
	sqlDone := make(chan error, 1)
	go func() {
		sqlDone <- m.Hooks.QuiesceAndShutdown(shutCtx, inst, portNum, socketPath, creds, fast)
	}()

	timer := time.NewTimer(grace)
	defer timer.Stop()

	select {
	case <-daemon.Done():
		return nil
	case err := <-sqlDone:
		if err == nil {
			select {
			case <-daemon.Done():
				return nil
			case <-timer.C:
			}
		} else {
			// Give the daemon a brief moment in case SHUTDOWN closed the TCP
			// connection while the server was already terminating.
			brief := time.NewTimer(minDuration(grace, 500*time.Millisecond))
			select {
			case <-daemon.Done():
				brief.Stop()
				return nil
			case <-brief.C:
			}
			if !forceEscalate {
				return err
			}
		}
	case <-timer.C:
	}

	if isDoneClosed(daemon.Done()) {
		return nil
	}
	if !forceEscalate {
		return fmt.Errorf("database daemon PID %d did not exit within %s", daemon.PID(), grace)
	}
	if err := daemon.ForceKill(); err != nil {
		return err
	}
	select {
	case <-daemon.Done():
		return nil
	case <-time.After(5 * time.Second):
		return fmt.Errorf("database daemon PID %d did not exit after force-kill", daemon.PID())
	}
}

func (m *Manager) shutdownGraceFor(fast, force bool) time.Duration {
	if m.ShutdownGrace > 0 {
		return m.ShutdownGrace
	}
	if force {
		return 5 * time.Second
	}
	if fast {
		return defaultShutdownGrace
	}
	return defaultQuiesceGrace
}

func (m *Manager) writeStoppedRuntime(rtPath, instID string, prev sandbox.RuntimeState) error {
	stopped := sandbox.RuntimeState{
		SchemaVersion:    sandbox.StateSchemaVersion,
		State:            sandbox.StateStopped,
		Host:             "127.0.0.1",
		Port:             prev.Port,
		DataDir:          m.Layout.DataDir(instID),
		StartedAt:        prev.StartedAt,
		StoppedAt:        time.Now().UTC(),
		LastCrashSummary: prev.LastCrashSummary,
	}
	return sandbox.WriteRuntimeState(rtPath, stopped)
}

func (m *Manager) executablePath() (string, error) {
	if m.Executable != "" {
		return m.Executable, nil
	}
	return os.Executable()
}

func (m *Manager) childEnv() []string {
	if len(m.ExtraEnv) == 0 {
		return nil
	}
	env := append([]string(nil), os.Environ()...)
	env = append(env, m.ExtraEnv...)
	return env
}

func (m *Manager) openSupervisorLogger(instanceID string) (func(format string, args ...any), func()) {
	logPath := m.Layout.SupervisorLogPath(instanceID)
	var f *os.File
	if _, statErr := os.Stat(m.Layout.InstanceJSONPath(instanceID)); statErr == nil {
		if opened, err := openOwnerOnlyAppendLog(logPath); err == nil {
			f = opened
		}
	}
	var mu sync.Mutex
	logf := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if f == nil {
			return
		}
		ts := time.Now().UTC().Format(time.RFC3339Nano)
		_, _ = fmt.Fprintf(f, "%s %s\n", ts, fmt.Sprintf(format, args...))
	}
	closeFn := func() {
		mu.Lock()
		defer mu.Unlock()
		if f != nil {
			_ = f.Close()
			f = nil
		}
	}
	return logf, closeFn
}

// --- Authenticated Control IPC ---

type ipcRequest struct {
	Action string `json:"action"`
	Token  string `json:"token"`
	Fast   bool   `json:"fast,omitempty"`
	Force  bool   `json:"force,omitempty"`
}

type ipcResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type ipcShutdownReq struct {
	Fast    bool
	Force   bool
	replyCh chan error
	ackDone chan struct{}
}

type controlServer struct {
	network    string
	endpoint   string
	token      string
	ln         net.Listener
	shutdownCh chan ipcShutdownReq
	closed     chan struct{}
	closeOnce  sync.Once
}

func (m *Manager) startControlServer(instanceID string) (*controlServer, error) {
	token, err := sandbox.GenerateSecretHex()
	if err != nil {
		return nil, sandbox.NewExitError(sandbox.ExitStateIO, "generate control IPC token", err)
	}
	if err := sandbox.WriteControlToken(m.Layout.ControlTokenPath(instanceID), token); err != nil {
		return nil, err
	}

	ln, network, endpoint, err := controlListen(m.Layout, instanceID)
	if err != nil {
		_ = sandbox.RemoveWithRetry(m.Layout.ControlTokenPath(instanceID))
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "start control IPC listener", err)
	}

	srv := &controlServer{
		network:    network,
		endpoint:   endpoint,
		token:      token,
		ln:         ln,
		shutdownCh: make(chan ipcShutdownReq, 1),
		closed:     make(chan struct{}),
	}
	go srv.serve()
	return srv, nil
}

func (s *controlServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *controlServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	reader := bufio.NewReader(io.LimitReader(conn, maxIPCMessageBytes))
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		writeIPCResp(conn, ipcResponse{OK: false, Error: "malformed request"})
		return
	}
	var req ipcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		writeIPCResp(conn, ipcResponse{OK: false, Error: "invalid JSON"})
		return
	}

	// Constant-time token validation against owner-only ctrl.token.
	if len(req.Token) == 0 || subtle.ConstantTimeCompare([]byte(req.Token), []byte(s.token)) != 1 {
		writeIPCResp(conn, ipcResponse{OK: false, Error: "unauthorized"})
		return
	}

	switch req.Action {
	case "ping":
		writeIPCResp(conn, ipcResponse{OK: true})
	case "shutdown":
		_ = conn.SetDeadline(time.Time{})
		replyCh := make(chan error, 1)
		ackDone := make(chan struct{})
		select {
		case s.shutdownCh <- ipcShutdownReq{Fast: req.Fast, Force: req.Force, replyCh: replyCh, ackDone: ackDone}:
		case <-s.closed:
			writeIPCResp(conn, ipcResponse{OK: false, Error: "supervisor shutting down"})
			return
		default:
			writeIPCResp(conn, ipcResponse{OK: false, Error: "shutdown already in progress"})
			return
		}
		select {
		case shutErr := <-replyCh:
			if shutErr != nil {
				writeIPCResp(conn, ipcResponse{OK: false, Error: shutErr.Error()})
				close(ackDone)
				return
			}
			writeIPCResp(conn, ipcResponse{OK: true})
			close(ackDone)
		case <-s.closed:
			writeIPCResp(conn, ipcResponse{OK: false, Error: "supervisor shutting down"})
			close(ackDone)
		}
	default:
		writeIPCResp(conn, ipcResponse{OK: false, Error: "unknown action"})
	}
}

func (s *controlServer) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.closeOnce.Do(func() {
		close(s.closed)
		err = s.ln.Close()
		if s.network == "unix" && s.endpoint != "" {
			_ = os.Remove(s.endpoint)
		}
	})
	return err
}

func writeIPCResp(conn net.Conn, resp ipcResponse) {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = conn.Write(b)
}

func sendControlShutdown(ctx context.Context, network, endpoint, token string, fast, force bool) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, endpoint)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	req := ipcRequest{
		Action: "shutdown",
		Token:  token,
		Fast:   fast,
		Force:  force,
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err := conn.Write(b); err != nil {
		return err
	}

	reader := bufio.NewReader(io.LimitReader(conn, maxIPCMessageBytes))
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	var resp ipcResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("invalid control IPC response: %w", err)
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}

// --- Internal Helpers ---

func acquireInstanceLockOrYieldToIPC(ctx context.Context, lockPath string, ipcCh <-chan ipcShutdownReq) (*flock.FileLock, *ipcShutdownReq, error) {
	delay := 10 * time.Millisecond
	for {
		select {
		case req := <-ipcCh:
			return nil, &req, nil
		default:
		}
		lock, ok, err := flock.TryAcquire(lockPath)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			_ = lock.WriteHolderInfo(os.Getpid())
			return lock, nil, nil
		}
		timer := time.NewTimer(delay)
		select {
		case req := <-ipcCh:
			timer.Stop()
			return nil, &req, nil
		case <-ctx.Done():
			timer.Stop()
			return nil, nil, ctx.Err()
		case <-timer.C:
		}
		if delay < 50*time.Millisecond {
			delay *= 2
			if delay > 50*time.Millisecond {
				delay = 50 * time.Millisecond
			}
		}
	}
}

func checkMinFreeRAM(minFreeMB int) error {
	if minFreeMB <= 0 {
		return nil
	}
	availMB, err := procinfo.AvailableRAMMB()
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "query host available RAM", err)
	}
	if availMB < int64(minFreeMB) {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("available host RAM %d MiB is below --min-free-ram=%d MiB", availMB, minFreeMB),
			"free host memory or lower --min-free-ram",
			nil,
		)
	}
	return nil
}

func errorFrame(err error) ReadinessFrame {
	if err == nil {
		return ReadinessFrame{OK: false, Error: "unknown error", ExitCode: sandbox.ExitRuntime}
	}
	code := sandbox.ExitCode(err)
	var hint string
	var ee *sandbox.ExitError
	if errors.As(err, &ee) {
		hint = ee.Hint
	}
	return ReadinessFrame{
		OK:       false,
		Error:    err.Error(),
		ExitCode: code,
		Hint:     hint,
	}
}

func formatStartupFailure(readyErr error, diag *sandbox.DiagnosedError, exitCode int, tail string) error {
	if diag != nil {
		return sandbox.NewExitErrorWithHint(sandbox.ExitRuntime, diag.Summary, diag.Remediation, diag.Cause)
	}
	msg := fmt.Sprintf("database daemon failed to start (exit code %d)", exitCode)
	if trimmed := strings.TrimSpace(tail); trimmed != "" {
		msg = fmt.Sprintf("%s: %s", msg, trimmed)
	}
	return sandbox.NewExitError(sandbox.ExitRuntime, msg, readyErr)
}

func fileSizeOrZero(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Size()
}

func readLogTail(path string, fromOffset int64, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	size := fi.Size()
	start := fromOffset
	if start < 0 || start > size {
		start = 0
	}
	if maxBytes > 0 && size-start > maxBytes {
		start = size - maxBytes
	}
	if start > 0 {
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			return ""
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return ""
	}
	return string(data)
}

func isDoneClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func waitPIDExit(ctx context.Context, pid int, createTimeNS int64) bool {
	if pid <= 0 {
		return true
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if !procinfo.IsAlive(pid, createTimeNS) {
			return true
		}
		select {
		case <-ctx.Done():
			return !procinfo.IsAlive(pid, createTimeNS)
		case <-ticker.C:
		}
	}
}

func waitCmdWithTimeout(cmd *exec.Cmd, timeout time.Duration) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		_ = cmd.Process.Kill()
		<-done
	}
}

func parseDurationOrDefault(raw string, def time.Duration) time.Duration {
	if d := parseOptionalDuration(raw); d > 0 {
		return d
	}
	return def
}

func parseOptionalDuration(raw string) time.Duration {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0" || s == "0s" {
		return 0
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0
	}
	return d
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
