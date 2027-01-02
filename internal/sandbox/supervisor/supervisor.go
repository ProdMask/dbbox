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
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/internal/logtail"
	"github.com/ProdMask/dbbox/internal/sandbox/internal/waiting"
	"github.com/ProdMask/dbbox/internal/sandbox/port"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
)

const (
	maxBootAttempts         = 5
	defaultBootTimeout      = 2 * time.Minute
	defaultStopTimeout      = 60 * time.Second // for a server to end after it was asked to stop
	sqlStopTimeout          = 15 * time.Second // for it to answer SHUTDOWN
	stopRetryInterval       = 5 * time.Second  // when it could not be asked
	stopReplyMargin         = 15 * time.Second // for the supervisor to answer after the timeout
	controlPingTimeout      = 5 * time.Second
	defaultWatchGrace       = 10 * time.Second
	defaultIdlePollInterval = 30 * time.Second
	maxErrorLogTailBytes    = 8192
	maxIPCMessageBytes      = 4096
	twinRetryInterval       = 100 * time.Millisecond // while another supervisor keeps the port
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
	Fast bool
	// Force kills the server when Timeout is over.
	Force bool
	// Discard kills the server at once, because its data is deleted next.
	Discard bool
	// Delete says that the sandbox is deleted next, so its last state does not matter.
	Delete bool
	// Timeout is how long Stop waits for the server to end. Zero means 60 seconds.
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
	Reason   sandbox.Reason       `json:"reason,omitempty"`
}

// err returns the error that errorFrame has put into the frame.
func (f ReadinessFrame) err() *sandbox.ExitError {
	return sandbox.NewExitErrorWithHint(max(f.ExitCode, sandbox.ExitRuntime), f.Error, f.Hint, nil).Because(f.Reason)
}

// Manager coordinates Mode A (ephemeral), Mode B (detached supervisor),
// authenticated shutdown, and status reconciliation for sandboxes under Layout.
type Manager struct {
	Layout          sandbox.Layout
	SelfCmd         []string // e.g. []string{"__supervise"}
	WatchCmd        []string // e.g. []string{"__watch"}
	Hooks           DaemonHooks
	ReconcileIntent IntentReconciler
	// Progress optionally receives a line every few seconds while Stop waits.
	Progress io.Writer
	// Warn optionally receives what went wrong without making a call fail.
	Warn func(msg string)

	// Optional overrides for testing or embedding.
	Executable       string
	ExtraEnv         []string
	IdlePollInterval time.Duration
	ShutdownGrace    time.Duration
}

type spawnConfig struct {
	Bin          string
	Args         []string
	Dir          string
	ErrorLogPath string
	CPUs         int
	ExtraEnv     []string
}

type containedDaemon interface {
	PID() int
	StartID() string
	JobHandle() uintptr
	Done() <-chan struct{}
	ExitStatus() (int, error)
	ForceKill() error
	Close() error
}

// StartDetached launches a detached per-instance supervisor process (Mode B)
// using cross-platform stdio cancel/readiness pipes and waits for its single
// JSON readiness frame. Callers MUST NOT hold instance.lock or global.lock when calling
// StartDetached.
func (m *Manager) StartDetached(ctx context.Context, inst sandbox.Instance, preferredPort int) (sandbox.RuntimeState, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if inst.ID == "" {
		return sandbox.RuntimeState{}, sandbox.NewExitError(sandbox.ExitUsage, "sandbox ID is empty", nil)
	}
	if err := RefuseInChild(); err != nil {
		return sandbox.RuntimeState{}, err
	}

	exe, err := m.executablePath()
	if err != nil {
		return sandbox.RuntimeState{}, sandbox.NewExitError(sandbox.ExitRuntime, "resolve executable path for detached supervisor", err)
	}

	selfCmd := m.SelfCmd
	if len(selfCmd) == 0 {
		selfCmd = []string{"__supervise"}
	}
	args, env := m.childCommand(selfCmd, inst.ID, preferredPort)
	logStart := fileSizeOrZero(m.Layout.SupervisorLogPath(inst.ID))

	bootTimeout := parseDurationOrDefault(inst.BootTimeout, defaultBootTimeout)
	bootCtx, cancel := context.WithTimeout(ctx, bootTimeout)
	defer cancel()

	program := exe
	var programLock *flock.FileLock
	if runtime.GOOS == "windows" && isTemporaryProgram(exe, os.TempDir()) {
		if programLock, err = flock.Acquire(bootCtx, m.Layout.GlobalLockPath()); err != nil {
			return sandbox.RuntimeState{}, sandbox.NewExitError(sandbox.ExitRuntime, "acquire global lock to start the supervisor", err)
		}
		defer func() { _ = programLock.Release() }()
		_ = programLock.WriteHolderInfo(os.Getpid())
		program = ownProgram(exe, m.Layout.InstanceDir(inst.ID))
	}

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

	// Not in the folder of the caller: on Windows nobody could delete it then.
	var cmd *exec.Cmd
	var stopsWithCaller bool
	err = sandbox.RetryWhileInUse(func() (err error) { // a virus scanner may look at a new copy
		cmd, stopsWithCaller, err = startDetachedProcess(program, m.Layout.StateDir, args, env, cancelR, readyW, devNull)
		return err
	})
	if err != nil && program != exe {
		// The sandbox may have been removed just now. The supervisor says so then.
		cmd, stopsWithCaller, err = startDetachedProcess(exe, m.Layout.StateDir, args, env, cancelR, readyW, devNull)
	}
	_ = programLock.Release()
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
			msg := notReadyText(inst.Name, bootTimeout)
			if gotFrame && frame.Reason == sandbox.ReasonBusy {
				return sandbox.RuntimeState{}, sandbox.NewExitErrorWithHint(sandbox.ExitRuntime, msg+": "+frame.Error, frame.Hint, bootCtx.Err()).Because(frame.Reason)
			}
			if fileSizeOrZero(m.Layout.SupervisorLogPath(inst.ID)) == logStart {
				return sandbox.RuntimeState{}, m.noFrameError(inst.ID, logStart, msg, bootCtx.Err())
			}
			return sandbox.RuntimeState{}, sandbox.NewExitErrorWithHint(sandbox.ExitRuntime, msg, slowStartHint, bootCtx.Err())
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
		return sandbox.RuntimeState{}, m.noFrameError(inst.ID, logStart, "supervisor exited before reporting readiness", nil)
	}

	var frame ReadinessFrame
	if err := json.Unmarshal([]byte(trimmed), &frame); err != nil {
		waitCmdWithTimeout(cmd, 3*time.Second)
		return sandbox.RuntimeState{}, m.noFrameError(inst.ID, logStart, "decode supervisor readiness frame", err)
	}

	if !frame.OK {
		waitCmdWithTimeout(cmd, 3*time.Second)
		return sandbox.RuntimeState{}, frame.err()
	}

	// Another supervisor may have been faster and answers for the sandbox.
	frame.Runtime.StopsWithCaller = stopsWithCaller && frame.Runtime.SupervisorPID == cmd.Process.Pid
	finishDetachedParent(cmd)
	return frame.Runtime, nil
}

const slowStartHint = "a slow or busy computer needs more time: 'up' and 'run' have a flag for it, for example --boot-timeout 10m"

func notReadyText(name string, timeout time.Duration) string {
	return fmt.Sprintf("the server of sandbox %q was not ready after %s", name, timeout)
}

// bootCutOff is the error of a temporary sandbox whose start was cut off: the time was
// over, or the caller has cancelled it.
func bootCutOff(ctx, bootCtx context.Context, name string, timeout time.Duration) error {
	if errors.Is(bootCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		return sandbox.NewExitErrorWithHint(sandbox.ExitRuntime, notReadyText(name, timeout), slowStartHint, bootCtx.Err())
	}
	return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("the start of sandbox %q was cancelled", name), bootCtx.Err())
}

// cleanupCancelledDetachedBoot cleanly shuts down a supervisor that committed
// boot right as StartDetached was cancelled, avoiding blind SIGKILL/TerminateProcess.
func (m *Manager) cleanupCancelledDetachedBoot(inst sandbox.Instance, rt sandbox.RuntimeState, cmd *exec.Cmd) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ilock, err := flock.Acquire(ctx, m.Layout.InstanceLockPath(inst.ID))
	if err == nil {
		_ = ilock.WriteHolderInfo(os.Getpid())
		err = m.Stop(ctx, inst, StopOpts{Fast: true, Timeout: 10 * time.Second})
		_ = ilock.Release()
	}
	if err != nil {
		// The supervisor goes on until its server has ended.
		finishDetachedParent(cmd)
		return
	}
	waitCmdWithTimeout(cmd, 2*time.Second)
	_ = m.releasePortForSupervisor(context.Background(), rt.Port, inst.ID, rt.SupervisorPID)
}

// RunSupervisorLoop executes the detached Mode B supervisor lifecycle for
// instanceID, reading mid-boot cancellation from os.Stdin and emitting a single
// ReadinessFrame JSON line to os.Stdout.
func (m *Manager) RunSupervisorLoop(ctx context.Context, instanceID string, preferredPort int) error {
	becomeSupervisor()
	return m.runSupervisorLoopIO(ctx, instanceID, preferredPort, os.Stdin, os.Stdout)
}

func (m *Manager) runSupervisorLoopIO(ctx context.Context, instanceID string, preferredPort int, stdin io.Reader, stdout io.WriteCloser) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Hooks == nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "supervisor hooks not configured", nil)
	}

	logf := m.supervisorLogger(instanceID)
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
	selfStartID := selfInfo.StartID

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
		twin          int // another supervisor of this sandbox that has the port
	)
	cancelled := func(err error) error {
		if twin == 0 {
			return sandbox.NewExitError(sandbox.ExitRuntime, "startup cancelled", err)
		}
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("process %d, which also starts or stops this sandbox, still has port %d", twin, allocatedPort),
			"try again; if it stays so, end that process",
			nil,
		).Because(sandbox.ReasonBusy)
	}

	for attempt := 1; attempt <= maxBootAttempts; attempt++ {
		if err := bootCtx.Err(); err != nil {
			disarmCancelPipe()
			writeReadyFrame(errorFrame(cancelled(err)))
			return err
		}

		// Peek at instance.json before acquiring locks: a concurrent rm may have
		// removed the instance.
		peekInst, err := sandbox.ReadInstance(m.Layout.InstanceJSONPath(instanceID))
		if err != nil {
			disarmCancelPipe()
			if errors.Is(err, os.ErrNotExist) {
				logf("instance.json absent before boot attempt %d; exiting cleanly", attempt)
				writeReadyFrame(ReadinessFrame{OK: false, Error: "sandbox removed concurrently", ExitCode: sandbox.ExitRuntime, Reason: sandbox.ReasonNotFound})
				return nil
			}
			writeReadyFrame(errorFrame(err))
			return err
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
			SupervisorStartID: selfStartID,
			PinnedPort:        peekInst.PinnedPort,
			PreferredPort:     effPreferred,
			Exclude:           excludedPorts,
		})
		if err != nil {
			disarmCancelPipe()
			if bootCtx.Err() != nil {
				err = cancelled(err)
			}
			writeReadyFrame(errorFrame(err))
			return err
		}
		allocatedPort = allocRes.Port
		if allocRes.BorrowedFrom == 0 {
			logf("attempt=%d allocated port=%d", attempt, allocatedPort)
		} else if allocRes.BorrowedFrom != twin {
			logf("port=%d is reserved by another supervisor of this sandbox, pid=%d", allocatedPort, allocRes.BorrowedFrom)
		}
		twin = allocRes.BorrowedFrom

		if twin == 0 && attempt == 1 && peekInst.MinFreeRAMMB > 0 {
			if err := checkMinFreeRAM(peekInst.MinFreeRAMMB); err != nil {
				_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
				disarmCancelPipe()
				writeReadyFrame(errorFrame(err))
				return err
			}
		}

		// Guard against concurrent rm deleting <inst> between Step 1 and Step 2.
		if _, statErr := os.Stat(m.Layout.InstanceJSONPath(instanceID)); errors.Is(statErr, os.ErrNotExist) {
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			disarmCancelPipe()
			logf("instance.json removed before instance.lock; exiting cleanly")
			writeReadyFrame(ReadinessFrame{OK: false, Error: "sandbox removed concurrently", ExitCode: sandbox.ExitRuntime, Reason: sandbox.ReasonNotFound})
			return nil
		}

		// Tier 2 (instance.lock): confirm instance exists, reconcile restore
		// intent, check idempotent running state, boot daemon, write state.
		ilock, err := flock.Acquire(bootCtx, m.Layout.InstanceLockPath(instanceID))
		if err != nil {
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			disarmCancelPipe()
			if bootCtx.Err() != nil {
				err = cancelled(err)
			}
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
				writeReadyFrame(ReadinessFrame{OK: false, Error: "sandbox removed concurrently", ExitCode: sandbox.ExitRuntime, Reason: sandbox.ReasonNotFound})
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
			if liveRT.StopRequestedAt != nil {
				err := sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("sandbox %q can't be started now", inst.Name), sandbox.ErrStillStopping).Because(sandbox.ReasonBusy)
				writeReadyFrame(errorFrame(err))
				return err
			}
			logf("instance already running on port=%d pid=%d; returning idempotently", liveRT.Port, liveRT.DBPID)
			writeReadyFrame(ReadinessFrame{OK: true, Runtime: liveRT})
			return nil
		}
		if twin != 0 {
			// It has failed, or stops the server of the last run and is about to end. Its
			// port is free then. This is no attempt to start the server.
			_ = ilock.Release()
			select {
			case <-time.After(twinRetryInterval):
			case <-bootCtx.Done():
			}
			attempt--
			continue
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
				removeSocketFiles(socketPath)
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
					removeSocketFiles(socketPath)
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
				removeSocketFiles(socketPath)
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
			m.removeControlFiles(instanceID, ctrlSrv)
			if socketPath != "" {
				removeSocketFiles(socketPath)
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
			DBStartID:           daemon.StartID(),
			SupervisorPID:       os.Getpid(),
			SupervisorStartID:   selfStartID,
			ControlEndpoint:     ctrlSrv.endpoint,
			ControlNetwork:      ctrlSrv.network,
			DataDir:             m.Layout.DataDir(instanceID),
			Settings:            sandbox.SettingsOf(inst),
			StartedAt:           now,
			PortFallbackWarning: allocRes.FallbackWarning,
		}
		if ttl := parseOptionalDuration(inst.TTL); ttl > 0 {
			exp := now.Add(ttl)
			rt.ExpiresAt = &exp
		}

		if err := sandbox.WriteRuntimeState(m.Layout.RuntimeJSONPath(instanceID), rt); err != nil {
			_ = ctrlSrv.Close()
			m.removeControlFiles(instanceID, ctrlSrv)
			if socketPath != "" {
				removeSocketFiles(socketPath)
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

		if err := m.updatePortDBIdentityTier1(allocatedPort, instanceID, inst.Name, os.Getpid(), selfStartID, daemon.PID(), daemon.StartID()); err != nil {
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

	// Stopping is only a request: the loop goes on until the server has ended. So a
	// command can still force it while the server takes its time.
	var (
		asked       bool             // the server has got a stop request
		killed      bool             // the supervisor has killed it
		waiter      *ipcShutdownReq  // the command that waits for the end and holds instance.lock
		waiterGone  <-chan struct{}  // closed when it does not wait any more
		waiterLimit <-chan time.Time // the end of its timeout
		retryStop   <-chan time.Time
		killAt      time.Time // when a server that can't be asked to stop is killed
		ctxDone     = ctx.Done()
	)
	kill := func() {
		killed = true
		_ = daemon.ForceKill()
	}
	ask := func(fast bool, limit time.Duration) error {
		if asked {
			return nil
		}
		err := m.requestStop(daemon, inst, allocatedPort, socketPath, creds, fast, limit)
		asked = err == nil
		return err
	}
	answer := func(resp ipcResponse) {
		waiter.replyCh <- resp
		waiter, waiterGone, waiterLimit = nil, nil, nil
	}

	// stopFor handles the request of a command. The command holds instance.lock.
	stopFor := func(req ipcShutdownReq) {
		logf("stop requested: mode=%s force=%v timeout=%s", req.Mode, req.Force, req.Timeout)
		waiter, waiterGone, waiterLimit = &req, req.gone, time.After(req.Timeout)
		if req.Mode == stopDiscard {
			kill()
			return
		}
		if err := ask(req.Mode == stopFast, minDuration(req.Timeout, sqlStopTimeout)); err != nil {
			logf("the server could not be asked to stop: %v", err)
			if req.Force {
				kill()
				return
			}
			answer(ipcResponse{Error: err.Error()})
		}
	}

	// stopItself handles an expired TTL or a signal. It waits as long as the server
	// needs, and kills only one that could not be asked to stop.
	stopItself := func(reason string) {
		if asked {
			return
		}
		logf("stopping: %s", reason)
		if killAt.IsZero() {
			killAt = time.Now().Add(m.shutdownGrace())
		}
		retryStop = time.After(stopRetryInterval)
		ilock, req, err := acquireInstanceLockOrYieldToIPC(context.Background(), m.Layout.InstanceLockPath(instanceID), ctrlSrv.shutdownCh)
		if req != nil {
			stopFor(*req)
			return
		}
		if err != nil {
			logf("failed to acquire instance.lock: %v", err)
		} else if own, isOwn := m.ownRuntime(instanceID, selfStartID); isOwn && own.StopRequestedAt == nil {
			now := time.Now().UTC()
			own.StopRequestedAt = &now
			_ = sandbox.WriteRuntimeState(m.Layout.RuntimeJSONPath(instanceID), own)
		}
		err = ask(true, sqlStopTimeout)
		_ = ilock.Release()
		if err != nil {
			logf("the server could not be asked to stop: %v", err)
			if time.Now().After(killAt) {
				kill()
			}
		}
	}

	// finish cleans up after the server has ended.
	finish := func() error {
		_ = daemon.Close()
		exitCode, _ := daemon.ExitStatus()
		logf("server ended: exit code %d, asked=%v killed=%v", exitCode, asked, killed)

		var ilock *flock.FileLock
		if waiter == nil {
			var err error
			ilock, waiter, err = acquireInstanceLockOrYieldToIPC(context.Background(), m.Layout.InstanceLockPath(instanceID), ctrlSrv.shutdownCh)
			if err != nil {
				logf("failed to acquire instance.lock: %v", err)
			}
		}
		// While this supervisor waited for the lock the sandbox may have been removed
		// or started again. The files belong to the new supervisor then.
		own, isOwn := m.ownRuntime(instanceID, selfStartID)
		wanted := asked || own.StopRequestedAt != nil
		if wanted && m.shutdownLogged(instanceID) {
			exitCode = 0 // whatever has happened after its last message
		}
		if _, err := os.Stat(m.Layout.InstanceJSONPath(instanceID)); isOwn || errors.Is(err, os.ErrNotExist) {
			m.removeControlFiles(instanceID, ctrlSrv)
			if socketPath != "" {
				removeSocketFiles(socketPath)
			}
		}
		if waiter != nil {
			// That command holds the lock, writes the state and releases the port.
			resp := ipcResponse{OK: true}
			if !killed {
				resp.ExitCode = exitCode
			}
			ackDone := waiter.ackDone
			answer(resp)
			select {
			case <-ackDone:
			case <-time.After(2 * time.Second):
			}
			_ = ctrlSrv.Close()
			return nil
		}

		_ = ctrlSrv.Close()
		if isOwn && ilock != nil {
			own.Port, own.StartedAt = allocatedPort, rt.StartedAt
			if killed || (exitCode == 0 && wanted) {
				_ = m.writeStoppedRuntime(m.Layout.RuntimeJSONPath(instanceID), instanceID, own)
			} else {
				_ = m.writeCrashedRuntime(instanceID, own)
			}
		}
		_ = ilock.Release()

		// Release port under Tier 1 strictly AFTER releasing Tier 2 instance.lock.
		_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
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
			stopFor(req)

		case <-waiterGone:
			// The server goes on shutting down. Its end is handled without the command.
			waiter, waiterGone, waiterLimit = nil, nil, nil

		case <-waiterLimit:
			switch {
			case isDoneClosed(daemon.Done()):
			case waiter.Force:
				kill()
			default:
				answer(ipcResponse{StillStopping: true})
			}

		case <-daemon.Done():
			return finish()

		case <-ttlCh:
			stopItself("ttl-expired")

		case <-retryStop:
			stopItself("trying again")

		case <-idleTickCh:
			if idleInFlight || asked {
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
				stopItself("idle-ttl-expired")
			}

		case sig := <-sigCh:
			stopItself(fmt.Sprintf("signal-%v", sig))

		case <-ctxDone:
			ctxDone = nil
			stopItself("context-cancelled")
		}
	}
}

type idleSample struct {
	threads   int64
	questions int64
	at        time.Time
	err       error
}

// ownIdleQuestions is what one idle check adds to the Questions counter: its
// SHOW STATUS and the COM_QUIT of the check before it.
const ownIdleQuestions = 2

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
	if sample.threads <= 1 && deltaQ >= 0 && deltaQ <= ownIdleQuestions {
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
		return sandbox.NewExitError(sandbox.ExitUsage, "sandbox ID is empty", nil)
	}
	if err := RefuseInChild(); err != nil {
		return err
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
	selfStartID := selfInfo.StartID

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
		if bootCtx.Err() != nil {
			return bootCutOff(ctx, bootCtx, inst.Name, bootTimeout)
		}

		allocRes, err := m.allocatePortTier1(bootCtx, port.AllocateRequest{
			InstanceID:        inst.ID,
			InstanceName:      inst.Name,
			SupervisorPID:     os.Getpid(),
			SupervisorStartID: selfStartID,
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
				removeSocketFiles(socketPath)
			}
			exitCode, _ := daemon.ExitStatus()
			tail := readLogTail(m.Layout.ErrorLogPath(inst.ID), errLogOffset, maxErrorLogTailBytes)

			if bootCtx.Err() != nil {
				_ = ilock.Release()
				_ = m.releasePortForSupervisor(context.Background(), allocatedPort, inst.ID, os.Getpid())
				return bootCutOff(ctx, bootCtx, inst.Name, bootTimeout)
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
					removeSocketFiles(socketPath)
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
			DBStartID:           daemon.StartID(),
			SupervisorPID:       os.Getpid(),
			SupervisorStartID:   selfStartID,
			DataDir:             m.Layout.DataDir(inst.ID),
			StartedAt:           time.Now().UTC(),
			PortFallbackWarning: allocRes.FallbackWarning,
		}
		if err := sandbox.WriteRuntimeState(m.Layout.RuntimeJSONPath(inst.ID), rt); err != nil {
			_ = daemon.ForceKill()
			_ = daemon.Close()
			if socketPath != "" {
				removeSocketFiles(socketPath)
			}
			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, inst.ID, os.Getpid())
			return err
		}

		_ = ilock.Release()
		_ = m.updatePortDBIdentityTier1(allocatedPort, inst.ID, inst.Name, os.Getpid(), selfStartID, daemon.PID(), daemon.StartID())
		booted = true
		break
	}

	if !booted {
		return sandbox.NewExitError(sandbox.ExitRuntime, "exhausted port allocation attempts", nil)
	}

	defer func() {
		if !inst.Ephemeral {
			m.shutdownDaemon(daemon, inst, allocatedPort, socketPath, creds, m.shutdownGrace())
		}
		_ = daemon.Close() // kills it if it still runs
		if socketPath != "" {
			removeSocketFiles(socketPath)
		}
		if inst.Ephemeral {
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, inst.ID, os.Getpid())
			m.removeEphemeral(inst.ID)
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

	return m.runCommand(ctx, inst, rt, daemon.Done(), func() string {
		code, err := daemon.ExitStatus()
		if code < 0 && err != nil {
			return fmt.Sprintf(" (%v)", err) // signal: killed
		}
		return fmt.Sprintf(" (exit code %d)", code)
	}, onReady)
}

// runCommand runs onReady, or waits for ctx without it. When the server ends before
// that, it tells the user at once and returns an error afterwards: the command does
// not know why its connections fail.
func (m *Manager) runCommand(ctx context.Context, inst sandbox.Instance, rt sandbox.RuntimeState, ended <-chan struct{}, exitCode func() string, onReady func(sandbox.RuntimeState) error) error {
	finished := make(chan struct{})
	finish := sync.OnceFunc(func() { close(finished) })
	defer finish() // t.Fatal or a panic in onReady ends this function without a return
	died := make(chan string, 1)
	go func() {
		defer close(died)
		select {
		case <-finished:
		case <-ended:
			if ctx.Err() != nil {
				return
			}
			msg := "the database server has ended unexpectedly" + exitCode()
			if m.Progress != nil {
				fmt.Fprintf(m.Progress, "sandbox %q: %s\n", inst.Name, msg)
				logtail.Print(m.Progress, m.Layout.ErrorLogPath(inst.ID))
			}
			died <- msg
		}
	}()

	var err error
	if onReady != nil {
		err = onReady(rt)
	} else {
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-ended:
		}
	}
	finish()
	if msg, ok := <-died; ok {
		return sandbox.NewExitError(sandbox.ExitRuntime, msg, err)
	}
	return err
}

// RunWatchdogLoop executes the watch-first Mode A sidecar (used on macOS).
// It spawns and owns the database daemon directly while monitoring os.Stdin
// for EOF from the parent CLI; whenever stdin closes (normal teardown or
// parent SIGKILL), it shuts down the daemon cleanly (escalating to SIGKILL
// after grace), releases its port, and removes ephemeral instance directories.
func (m *Manager) RunWatchdogLoop(ctx context.Context, instanceID string, preferredPort int) error {
	becomeSupervisor()
	return m.runWatchdogLoopIO(ctx, instanceID, preferredPort, os.Stdin, os.Stdout)
}

func (m *Manager) runWatchdogLoopIO(ctx context.Context, instanceID string, preferredPort int, stdin io.Reader, stdout io.WriteCloser) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Hooks == nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "supervisor hooks not configured", nil)
	}

	logf := m.supervisorLogger(instanceID)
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
	selfStartID := selfInfo.StartID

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
			SupervisorStartID: selfStartID,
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
				removeSocketFiles(socketPath)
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
			DBStartID:           daemon.StartID(),
			SupervisorPID:       os.Getpid(),
			SupervisorStartID:   selfStartID,
			DataDir:             m.Layout.DataDir(instanceID),
			StartedAt:           time.Now().UTC(),
			PortFallbackWarning: allocRes.FallbackWarning,
		}
		if err := sandbox.WriteRuntimeState(m.Layout.RuntimeJSONPath(instanceID), rt); err != nil {
			_ = daemon.ForceKill()
			_ = daemon.Close()
			if socketPath != "" {
				removeSocketFiles(socketPath)
			}
			_ = ilock.Release()
			_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())
			writeReadyFrame(errorFrame(err))
			return err
		}

		_ = ilock.Release()
		_ = m.updatePortDBIdentityTier1(allocatedPort, instanceID, inst.Name, os.Getpid(), selfStartID, daemon.PID(), daemon.StartID())
		writeReadyFrame(ReadinessFrame{OK: true, Runtime: rt})
		booted = true
		break
	}

	if !booted {
		err := sandbox.NewExitError(sandbox.ExitRuntime, "exhausted port allocation attempts", nil)
		writeReadyFrame(errorFrame(err))
		return err
	}

	// Also when the server has died: the parent reports that and needs the log. It
	// closes stdin as soon as its command has ended.
	<-watchCtx.Done()

	if !inst.Ephemeral {
		m.shutdownDaemon(daemon, inst, allocatedPort, socketPath, creds, minDuration(m.shutdownGrace(), defaultWatchGrace))
	}
	_ = daemon.Close() // kills it if it still runs
	if socketPath != "" {
		removeSocketFiles(socketPath)
	}
	_ = m.releasePortForSupervisor(context.Background(), allocatedPort, instanceID, os.Getpid())

	if inst.Ephemeral {
		m.removeEphemeral(instanceID)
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
//
// The error is sandbox.ErrStillStopping when the server was asked to stop but has
// not ended in time, or ctx was cancelled meanwhile. It goes on shutting down then.
// After any other error it runs as before.
func (m *Manager) Stop(ctx context.Context, inst sandbox.Instance, opts StopOpts) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Hooks == nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "supervisor hooks not configured", nil)
	}
	if inst.ID == "" {
		return sandbox.NewExitError(sandbox.ExitUsage, "sandbox ID is empty", nil)
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultStopTimeout
	}

	rtPath := m.Layout.RuntimeJSONPath(inst.ID)
	rt, err := sandbox.LoadRuntimeState(m.Layout, inst.ID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	dataDir := m.Layout.DataDir(inst.ID)
	dbAlive := procinfo.Running(rt.DBPID, rt.DBStartID, dataDir)
	if !dbAlive && !procinfo.Running(rt.SupervisorPID, rt.SupervisorStartID, dataDir) {
		m.cleanupRuntimeFiles(inst.ID, rt)
		if rt.State != sandbox.StateStopped {
			m.warnUnsaved(ctx, inst, opts, m.writeStoppedRuntime(rtPath, inst.ID, rt))
		}
		return nil
	}

	askedBefore := rt.StopRequestedAt != nil
	if dbAlive && !askedBefore {
		now := time.Now().UTC()
		rt.StopRequestedAt = &now
		// The server is stopped also when this can't be saved: it may be what fills the disk.
		_ = sandbox.WriteRuntimeState(rtPath, rt)
	}
	done := waiting.Note(m.Progress, fmt.Sprintf("waiting for the server of sandbox %q to shut down", inst.Name))
	exitCode, err := m.stopServer(ctx, inst, rt, opts, askedBefore)
	done()
	if err != nil {
		if !askedBefore && !errors.Is(err, sandbox.ErrStillStopping) {
			rt.StopRequestedAt = nil
			_ = sandbox.WriteRuntimeState(rtPath, rt)
		}
		return err
	}

	m.cleanupRuntimeFiles(inst.ID, rt)
	if exitCode != 0 {
		_ = m.writeCrashedRuntime(inst.ID, rt)
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("the server of sandbox %q has ended with exit code %d while it was shutting down", inst.Name, exitCode),
			"look at the server log; the next 'up' repairs the data as after a crash",
			nil,
		)
	}
	m.warnUnsaved(ctx, inst, opts, m.writeStoppedRuntime(rtPath, inst.ID, rt))
	return nil
}

// warnUnsaved reports that the end of a server could not be saved.
func (m *Manager) warnUnsaved(ctx context.Context, inst sandbox.Instance, opts StopOpts, err error) {
	if err == nil || m.Warn == nil || opts.Delete || opts.Discard {
		return
	}
	msg := fmt.Sprintf("sandbox %q has stopped, but its state could not be saved", inst.Name)
	if rt, serr := m.Status(ctx, inst); serr == nil && rt.State == sandbox.StateCrashed {
		msg += "; 'ls' shows the sandbox as crashed until the next 'up'"
	}
	m.Warn(fmt.Sprintf("%s: %v", msg, err))
}

// stopServer makes the server end: through its supervisor or, when that is gone or
// does not answer, directly. exitCode is only known to the supervisor.
func (m *Manager) stopServer(ctx context.Context, inst sandbox.Instance, rt sandbox.RuntimeState, opts StopOpts, askedBefore bool) (exitCode int, err error) {
	dataDir := m.Layout.DataDir(inst.ID)
	serverRuns := func() bool { return procinfo.Running(rt.DBPID, rt.DBStartID, dataDir) }
	supervisorRuns := func() bool { return procinfo.Running(rt.SupervisorPID, rt.SupervisorStartID, dataDir) }

	if supervisorRuns() && rt.ControlNetwork != "" && rt.ControlEndpoint != "" {
		resp, sent, err := m.askSupervisor(ctx, inst.ID, rt, opts)
		switch {
		case err != nil && ctx.Err() != nil && !sent:
			return 0, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("sandbox %q was not stopped", inst.Name), ctx.Err())
		case err != nil && ctx.Err() != nil, err == nil && resp.StillStopping:
			return 0, stillStopping(ctx, inst.Name, opts.Timeout)
		case err == nil && resp.OK:
			endCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			waitPIDExit(endCtx, rt.SupervisorPID, rt.SupervisorStartID, dataDir)
			waitPIDExit(endCtx, rt.DBPID, rt.DBStartID, dataDir)
			return resp.ExitCode, nil
		case err == nil && serverRuns():
			return 0, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("sandbox %q was not stopped", inst.Name), errors.New(resp.Error))
		}
	}

	waitCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	if serverRuns() && !opts.Discard {
		err := m.askServer(waitCtx, inst, rt, opts.Fast)
		if err == nil || askedBefore {
			if !waitPIDExit(waitCtx, rt.DBPID, rt.DBStartID, dataDir) && (!opts.Force || ctx.Err() != nil) {
				return 0, stillStopping(ctx, inst.Name, opts.Timeout)
			}
		} else if !opts.Force {
			return 0, err
		}
	}

	killCtx, killCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer killCancel()
	if serverRuns() {
		// Strictly require Tier-2 verification (fails closed with ExitRefusal).
		if err := procinfo.VerifyTier2ForceKill(rt, m.Hooks.ExpectedExeNames(inst.Engine), dataDir); err != nil {
			return 0, err
		}
		if err := forceKillPID(rt.DBPID); err != nil {
			return 0, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("force-kill database PID %d", rt.DBPID), err)
		}
		if !waitPIDExit(killCtx, rt.DBPID, rt.DBStartID, dataDir) {
			return 0, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("database PID %d remained alive after force-kill", rt.DBPID), nil)
		}
	}
	// A supervisor that works ends by itself as soon as it gets the lock.
	if opts.Force && supervisorRuns() {
		m.verifyAndKillSupervisor(killCtx, rt.SupervisorPID, rt.SupervisorStartID, dataDir)
	}
	return 0, nil
}

func stillStopping(ctx context.Context, name string, timeout time.Duration) error {
	msg, reason := fmt.Sprintf("sandbox %q has not stopped within %s", name, timeout), sandbox.ReasonBusy
	if ctx.Err() != nil {
		msg, reason = fmt.Sprintf("interrupted before sandbox %q has stopped", name), sandbox.ReasonCanceled
	}
	return sandbox.NewExitErrorWithHint(
		sandbox.ExitRuntime,
		msg,
		"'up' waits for its end and starts it again; 'down --force' kills it when its timeout is over",
		sandbox.ErrStillStopping,
	).Because(reason)
}

// askServer asks a server to stop whose supervisor is gone or does not answer. It
// first makes sure that this is the server of the sandbox.
func (m *Manager) askServer(ctx context.Context, inst sandbox.Instance, rt sandbox.RuntimeState, fast bool) error {
	exes := m.Hooks.ExpectedExeNames(inst.Engine)
	foreign := false
	sqlErr := func() error {
		if err := procinfo.VerifyTier1PreSQL(rt, exes); err != nil {
			return err
		}
		creds, err := sandbox.ReadCredentials(m.Layout.CredentialsPath(inst.ID))
		if err != nil {
			return err
		}
		socket := sandbox.ExistingSocket(rt.Socket)
		verifyCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := m.Hooks.WaitAndVerifyReady(verifyCtx, inst, rt.Port, socket, creds); err != nil {
			foreign = sandbox.ExitCode(err) == sandbox.ExitRefusal
			return err
		}
		sqlCtx, cancelSQL := context.WithTimeout(ctx, sqlStopTimeout)
		defer cancelSQL()
		return m.Hooks.QuiesceAndShutdown(sqlCtx, inst, rt.Port, socket, creds, fast)
	}()
	if sqlErr == nil {
		return nil
	}
	// Nobody can log in. The process is asked itself, if it certainly is the right one.
	if !foreign && procinfo.VerifyTier2ForceKill(rt, exes, m.Layout.DataDir(inst.ID)) == nil && terminatePID(rt.DBPID) == nil {
		return nil
	}
	var ee *sandbox.ExitError
	if errors.As(sqlErr, &ee) {
		return sqlErr
	}
	return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("the server of sandbox %q can't be asked to stop", inst.Name), sqlErr)
}

// Status reconciles runtime.json against live OS process inspection without
// mutating on-disk state.
func (m *Manager) Status(_ context.Context, inst sandbox.Instance) (sandbox.RuntimeState, error) {
	if inst.ID == "" {
		return sandbox.RuntimeState{State: sandbox.StateAbsent}, nil
	}
	rt, err := sandbox.LoadRuntimeState(m.Layout, inst.ID)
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
		if errors.Is(err, sandbox.ErrNewerState) || procinfo.ProbeDataDir(m.Layout.DataDir(inst.ID)) != nil {
			return sandbox.RuntimeState{}, err
		}
		// Damaged, but no server runs: the next start writes a new file.
		return sandbox.RuntimeState{
			SchemaVersion:    sandbox.StateSchemaVersion,
			State:            sandbox.StateCrashed,
			Host:             "127.0.0.1",
			Port:             inst.LastPort,
			DataDir:          m.Layout.DataDir(inst.ID),
			LastCrashSummary: err.Error(),
		}, nil
	}

	switch rt.State {
	case sandbox.StateRunning:
		if procinfo.Running(rt.DBPID, rt.DBStartID, m.Layout.DataDir(inst.ID)) {
			return rt, nil
		}
		if rt.StopRequestedAt != nil && m.shutdownLogged(inst.ID) {
			rt.State = sandbox.StateStopped
			return rt, nil
		}
		rt.State = sandbox.StateCrashed
		if rt.LastCrashSummary == "" {
			rt.LastCrashSummary = m.lastErrorLine(inst.ID)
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
// global.lock, unless a supervisor that has started since then uses it. Callers
// MUST NOT hold Tier 2 instance.lock when calling this.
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
	if res := reg.Ports[portNum]; procinfo.Running(res.SupervisorPID, res.SupervisorStartID, m.Layout.DataDir(instanceID)) {
		return nil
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

func (m *Manager) verifyAndKillSupervisor(ctx context.Context, pid int, startID, dataDir string) {
	if pid <= 0 || pid == os.Getpid() {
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
	if !procinfo.IsAlive(pid, startID) {
		return
	}
	if !exeBaseMatches(info.ExeBase, filepath.Base(exe)) {
		return
	}
	_ = forceKillPID(pid)
	waitPIDExit(ctx, pid, startID, dataDir)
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
	if rt, err := sandbox.LoadRuntimeState(m.Layout, req.InstanceID); errors.Is(err, sandbox.ErrCopied) {
		// The supervisor of the original is no other one of this sandbox.
		for p, res := range reg.Ports {
			if res.InstanceID == req.InstanceID && res.SupervisorPID == rt.SupervisorPID && res.SupervisorStartID == rt.SupervisorStartID {
				delete(reg.Ports, p)
			}
		}
	}
	req.First = port.RangeStart + m.Layout.PortOffset(port.RangeEnd-port.RangeStart+1)
	req.Avoid = func() map[int]bool { return m.portsOfOthers(req.InstanceID) }
	res, err := port.Allocate(&reg, m.Layout, req)
	if err != nil {
		return port.AllocateResult{}, err
	}
	if err := sandbox.WritePortsRegistry(m.Layout.PortsPath(), reg); err != nil {
		return port.AllocateResult{}, err
	}
	return res, nil
}

// portsOfOthers returns the ports that the other sandboxes take at their next start.
// Somebody may have stored these addresses. A sandbox that can't be read is left out.
func (m *Manager) portsOfOthers(instanceID string) map[int]bool {
	ports := map[int]bool{}
	entries, _ := os.ReadDir(filepath.Join(m.Layout.StateDir, "i"))
	for _, e := range entries {
		if e.Name() == instanceID || !sandbox.IsInstanceID(e.Name()) {
			continue
		}
		if inst, err := sandbox.ReadInstance(m.Layout.InstanceJSONPath(e.Name())); err == nil {
			ports[inst.LastPort], ports[inst.PinnedPort] = true, true
		}
	}
	return ports
}

func (m *Manager) updatePortDBIdentityTier1(portNum int, instanceID, instanceName string, supPID int, supStartID string, dbPID int, dbStartID string) error {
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
		res.SupervisorStartID = supStartID
		res.DBPID = dbPID
		res.DBStartID = dbStartID
		if res.ReservedAt.IsZero() {
			res.ReservedAt = time.Now().UTC()
		}
		reg.Ports[portNum] = res
	}
	return sandbox.WritePortsRegistry(m.Layout.PortsPath(), reg)
}

// readOrInitPortsRegistry starts with an empty registry when ports.json is
// missing or damaged. It is only a cache: a port in use is found by the probe.
func readOrInitPortsRegistry(path string) (sandbox.PortsRegistry, error) {
	reg, err := sandbox.ReadPortsRegistry(path)
	if errors.Is(err, sandbox.ErrNewerState) {
		return sandbox.PortsRegistry{}, err
	}
	if err != nil {
		return sandbox.PortsRegistry{
			SchemaVersion: sandbox.StateSchemaVersion,
			Ports:         make(map[int]sandbox.PortReservation),
		}, nil
	}
	return reg, nil
}

func (m *Manager) checkAlreadyRunning(instanceID string) (sandbox.RuntimeState, bool) {
	rt, err := sandbox.LoadRuntimeState(m.Layout, instanceID)
	if err != nil || rt.State != sandbox.StateRunning {
		return sandbox.RuntimeState{}, false
	}
	if procinfo.Running(rt.DBPID, rt.DBStartID, m.Layout.DataDir(instanceID)) {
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
		removeSocketFiles(socketPath)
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
		Dir:          m.Layout.StateDir,
		ErrorLogPath: errLogPath,
		CPUs:         inst.CPUs,
		ExtraEnv:     append(sandbox.LibraryPathEnv(bin), m.ExtraEnv...),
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

// requestStop asks the server to shut down, with SQL or else with SIGTERM. nil means
// that the server has got the request or has ended.
func (m *Manager) requestStop(daemon containedDaemon, inst sandbox.Instance, portNum int, socketPath string, creds sandbox.Credentials, fast bool, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- m.Hooks.QuiesceAndShutdown(ctx, inst, portNum, socketPath, creds, fast)
	}()
	var err error
	select {
	case <-daemon.Done():
		return nil
	case err = <-result:
	}
	if err == nil {
		return nil
	}
	// It may have closed the connection because it is already terminating.
	select {
	case <-daemon.Done():
		return nil
	case <-time.After(minDuration(limit, 500*time.Millisecond)):
	}
	if terminatePID(daemon.PID()) == nil {
		return nil
	}
	return fmt.Errorf("the server can't be asked to stop: %w", err)
}

// shutdownDaemon stops a server of this process and kills it after grace.
func (m *Manager) shutdownDaemon(daemon containedDaemon, inst sandbox.Instance, portNum int, socketPath string, creds sandbox.Credentials, grace time.Duration) {
	if m.requestStop(daemon, inst, portNum, socketPath, creds, true, minDuration(grace, sqlStopTimeout)) == nil {
		select {
		case <-daemon.Done():
			return
		case <-time.After(grace):
		}
	}
	_ = daemon.ForceKill()
}

func (m *Manager) shutdownGrace() time.Duration {
	if m.ShutdownGrace > 0 {
		return m.ShutdownGrace
	}
	return defaultStopTimeout
}

// ownRuntime returns runtime.json and whether it is still the one that this
// supervisor has written. A damaged one counts as such. The caller holds
// instance.lock.
func (m *Manager) ownRuntime(instanceID, selfStartID string) (sandbox.RuntimeState, bool) {
	if _, err := os.Stat(m.Layout.InstanceJSONPath(instanceID)); err != nil {
		return sandbox.RuntimeState{}, false
	}
	rt, err := sandbox.ReadRuntimeState(m.Layout.RuntimeJSONPath(instanceID))
	if err != nil {
		return sandbox.RuntimeState{}, !errors.Is(err, sandbox.ErrNewerState)
	}
	return rt, rt.State == sandbox.StateRunning && rt.SupervisorPID == os.Getpid() && rt.SupervisorStartID == selfStartID
}

// shutdownLogged reports whether the server has logged a complete shutdown since its
// last start. It tells how a server has ended that nobody has watched.
func (m *Manager) shutdownLogged(instID string) bool {
	log := readLogTail(m.Layout.ErrorLogPath(instID), 0, 8192)
	return strings.LastIndex(log, "Shutdown complete") > strings.LastIndex(log, "ready for connections")
}

// lastErrorLine returns the last line with [ERROR] that the server has logged since it
// was last ready, or "". A dump can put any text into the log, so there are no control
// characters in it, and it is not longer than 300.
func (m *Manager) lastErrorLine(instID string) string {
	log := readLogTail(m.Layout.ErrorLogPath(instID), 0, 8192)
	log = log[max(strings.LastIndex(log, "ready for connections"), 0):]
	last := ""
	for line := range strings.Lines(log) {
		if strings.Contains(line, "[ERROR]") {
			last = line
		}
	}
	text := []rune(strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(last, " "))))
	if len(text) > 300 {
		return string(text[:300]) + "..."
	}
	return string(text)
}

func (m *Manager) writeCrashedRuntime(instID string, prev sandbox.RuntimeState) error {
	return sandbox.WriteRuntimeState(m.Layout.RuntimeJSONPath(instID), sandbox.RuntimeState{
		SchemaVersion:    sandbox.StateSchemaVersion,
		State:            sandbox.StateCrashed,
		Host:             "127.0.0.1",
		Port:             prev.Port,
		DataDir:          m.Layout.DataDir(instID),
		StartedAt:        prev.StartedAt,
		StoppedAt:        time.Now().UTC(),
		LastCrashSummary: m.lastErrorLine(instID),
	})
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

// supervisorLogger opens the log for each line. On Windows an open file would
// keep the instance folder from being removed, also by a command that this
// supervisor waits for.
func (m *Manager) supervisorLogger(instanceID string) func(format string, args ...any) {
	var mu sync.Mutex
	return func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if _, err := os.Stat(m.Layout.InstanceJSONPath(instanceID)); err != nil {
			return
		}
		f, err := openOwnerOnlyAppendLog(m.Layout.SupervisorLogPath(instanceID))
		if err != nil {
			return
		}
		defer func() { _ = f.Close() }()
		_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().UTC().Format(time.RFC3339Nano), fmt.Sprintf(format, args...))
	}
}

// --- Authenticated Control IPC ---

// How a server is stopped.
const (
	stopFast    = "fast"
	stopFull    = "full"    // with a full InnoDB purge and merge
	stopDiscard = "discard" // killed
)

type ipcRequest struct {
	Action    string `json:"action"`
	Token     string `json:"token"`
	Mode      string `json:"mode,omitempty"`
	Force     bool   `json:"force,omitempty"` // kill the server after the timeout
	TimeoutMS int64  `json:"timeout_ms,omitempty"`
}

type ipcResponse struct {
	OK            bool   `json:"ok"`
	Error         string `json:"error,omitempty"`
	StillStopping bool   `json:"still_stopping,omitempty"` // the timeout is over
	ExitCode      int    `json:"exit_code,omitempty"`      // of a server that was not killed
}

type ipcShutdownReq struct {
	Mode    string
	Force   bool
	Timeout time.Duration
	replyCh chan ipcResponse
	ackDone chan struct{}
	gone    chan struct{}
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
		stop := ipcShutdownReq{
			Mode:    req.Mode,
			Force:   req.Force,
			Timeout: time.Duration(req.TimeoutMS) * time.Millisecond,
			replyCh: make(chan ipcResponse, 1),
			ackDone: make(chan struct{}),
			gone:    make(chan struct{}),
		}
		if stop.Timeout <= 0 {
			stop.Timeout = defaultStopTimeout
		}
		// The command sends nothing more. The read ends when it does not wait any more.
		go func() {
			_, _ = reader.ReadByte()
			close(stop.gone)
		}()
		defer close(stop.ackDone)
		select {
		case s.shutdownCh <- stop:
		case <-s.closed:
			writeIPCResp(conn, ipcResponse{OK: false, Error: "supervisor shutting down"})
			return
		default:
			writeIPCResp(conn, ipcResponse{OK: false, Error: "shutdown already in progress"})
			return
		}
		select {
		case resp := <-stop.replyCh:
			writeIPCResp(conn, resp)
		case <-s.closed:
			writeIPCResp(conn, ipcResponse{OK: false, Error: "supervisor shutting down"})
		}
	default:
		writeIPCResp(conn, ipcResponse{OK: false, Error: "unknown action"})
	}
}

// Close leaves the socket file alone: it may belong to the next supervisor.
func (s *controlServer) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.closeOnce.Do(func() {
		close(s.closed)
		err = s.ln.Close()
	})
	return err
}

// removeControlFiles deletes the token and the socket file of srv. The caller holds
// instance.lock.
func (m *Manager) removeControlFiles(instanceID string, srv *controlServer) {
	_ = sandbox.RemoveWithRetry(m.Layout.ControlTokenPath(instanceID))
	if srv.network == "unix" {
		_ = os.Remove(srv.endpoint)
	}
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

// askSupervisor has the supervisor stop its server and returns its answer. An error
// means that nobody has answered, sent that the request may have arrived anyway.
func (m *Manager) askSupervisor(ctx context.Context, instID string, rt sandbox.RuntimeState, opts StopOpts) (resp ipcResponse, sent bool, err error) {
	token, err := sandbox.ReadControlToken(m.Layout.ControlTokenPath(instID))
	if err != nil {
		return ipcResponse{}, false, err
	}
	// A supervisor that hangs must not use up the timeout.
	pingCtx, cancel := context.WithTimeout(ctx, controlPingTimeout)
	defer cancel()
	resp, err = controlCall(pingCtx, rt.ControlNetwork, rt.ControlEndpoint, ipcRequest{Action: "ping", Token: token})
	if err == nil && !resp.OK {
		err = errors.New(resp.Error)
	}
	if err != nil {
		return ipcResponse{}, false, err
	}

	mode := stopFull
	if opts.Fast {
		mode = stopFast
	}
	if opts.Discard {
		mode = stopDiscard
	}
	callCtx, cancelCall := context.WithTimeout(ctx, opts.Timeout+stopReplyMargin)
	defer cancelCall()
	resp, err = controlCall(callCtx, rt.ControlNetwork, rt.ControlEndpoint, ipcRequest{
		Action:    "shutdown",
		Token:     token,
		Mode:      mode,
		Force:     opts.Force,
		TimeoutMS: opts.Timeout.Milliseconds(),
	})
	return resp, true, err
}

func controlCall(ctx context.Context, network, endpoint string, req ipcRequest) (ipcResponse, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, endpoint)
	if err != nil {
		return ipcResponse{}, err
	}
	defer func() { _ = conn.Close() }()
	unhook := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer unhook()

	b, err := json.Marshal(req)
	if err != nil {
		return ipcResponse{}, err
	}
	b = append(b, '\n')
	if _, err := conn.Write(b); err != nil {
		return ipcResponse{}, err
	}

	reader := bufio.NewReader(io.LimitReader(conn, maxIPCMessageBytes))
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return ipcResponse{}, err
	}
	var resp ipcResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return ipcResponse{}, fmt.Errorf("invalid control IPC response: %w", err)
	}
	return resp, nil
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
			fmt.Sprintf("the computer has %d MB of free memory, less than --min-free-ram %dM", availMB, minFreeMB),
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
	frame := ReadinessFrame{OK: false, Error: err.Error(), ExitCode: sandbox.ExitCode(err), Reason: sandbox.ReasonOf(err)}
	// The text of an ExitError ends with its hint, which has a field of its own here.
	if ee, ok := err.(*sandbox.ExitError); ok {
		withoutHint := *ee
		withoutHint.Hint = ""
		frame.Error, frame.Hint = withoutHint.Error(), ee.Hint
	}
	return frame
}

func formatStartupFailure(readyErr error, diag *sandbox.DiagnosedError, exitCode int, tail string) error {
	if diag != nil {
		cause := diag.Cause
		if cause == nil {
			cause = readyErr
		} else if readyErr != nil {
			cause = fmt.Errorf("%w; %w", cause, readyErr)
		}
		return sandbox.NewExitErrorWithHint(sandbox.ExitRuntime, diag.Summary, diag.Remediation, cause).Because(diag.Reason)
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

func waitPIDExit(ctx context.Context, pid int, startID, dataDir string) bool {
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if !procinfo.Running(pid, startID, dataDir) {
			return true
		}
		select {
		case <-ctx.Done():
			return !procinfo.Running(pid, startID, dataDir)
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

// removeSocketFiles deletes a dead server's unix socket and the ".lock" file
// that MySQL keeps next to it. A lock file left by a killed server stops the
// next start when its PID has been reused.
func removeSocketFiles(socketPath string) {
	_ = os.Remove(socketPath)
	_ = os.Remove(socketPath + ".lock")
}
