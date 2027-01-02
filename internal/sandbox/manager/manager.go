package manager

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/internal/logtail"
	"github.com/ProdMask/dbbox/internal/sandbox/internal/waiting"
	"github.com/ProdMask/dbbox/internal/sandbox/loader"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
	"github.com/ProdMask/dbbox/internal/sandbox/snapshot"
	"github.com/ProdMask/dbbox/internal/sandbox/supervisor"
)

const (
	defaultEngineSpec  = "mysql@8.4"
	defaultDatabase    = "app"
	defaultRAM         = "64M"
	defaultTimezone    = "+00:00"
	defaultBootTimeout = "2m"

	// How often "up" starts over when the sandbox is removed while it works on it.
	maxUpAgain = 3

	// A full InnoDB shutdown of a big sandbox can take minutes.
	slowStopTimeout = 10 * time.Minute
)

// EngineManager abstracts engine binary resolution and cache management.
// *engine.Manager implements this interface directly.
type EngineManager interface {
	Resolve(ctx context.Context, spec sandbox.EngineSpec, engineDirOverride string) (engine.ResolvedEngine, error)
	Install(ctx context.Context, spec sandbox.EngineSpec) (engine.ResolvedEngine, error)
	ListInstalled() ([]engine.InstalledEngine, error)
	VerifyCached(ctx context.Context) ([]engine.InstalledEngine, error)
	RemoveCached(ctx context.Context, spec sandbox.EngineSpec, pruneTemplates bool) ([]string, error)
}

// Supervisor abstracts detached and ephemeral daemon supervision.
// *supervisor.Manager implements this interface directly.
type Supervisor interface {
	StartDetached(ctx context.Context, inst sandbox.Instance, preferredPort int) (sandbox.RuntimeState, error)
	RunEphemeral(ctx context.Context, inst sandbox.Instance, onReady func(sandbox.RuntimeState) error) error
	Stop(ctx context.Context, inst sandbox.Instance, opts supervisor.StopOpts) error
	Status(ctx context.Context, inst sandbox.Instance) (sandbox.RuntimeState, error)
	ReleasePort(ctx context.Context, portNum int, instanceID string) error
	RunSupervisorLoop(ctx context.Context, instanceID string, preferredPort int) error
	RunWatchdogLoop(ctx context.Context, instanceID string, preferredPort int) error
}

// Snapshotter abstracts quiesced CoW snapshot persistence and restore-intent
// reconciliation. *snapshot.Manager implements this interface directly.
type Snapshotter interface {
	Save(ctx context.Context, inst sandbox.Instance, opts snapshot.SaveOptions) (snapshot.SaveResult, error)
	Restore(ctx context.Context, inst sandbox.Instance, opts snapshot.RestoreOptions) (snapshot.RestoreResult, error)
	List(instDir string) ([]sandbox.SnapshotMeta, error)
	Remove(ctx context.Context, inst sandbox.Instance, snapName string) error
	ReconcileRestoreIntent(instDir string) error
}

// DumpLoader abstracts pre-load dump verification and hardened streaming SQL
// loading. *loader.Loader implements this interface directly.
type DumpLoader interface {
	Inspect(ctx context.Context, dumpPath string, opts sandbox.GateOptions) (sandbox.GateResult, error)
	Load(ctx context.Context, req loader.ClientLoadRequest) (loader.ClientLoadResult, error)
}

// Manager orchestrates the full lifecycle of local MySQL and MariaDB sandboxes.
type Manager struct {
	Layout        sandbox.Layout
	Options       sandbox.Options
	EngineManager EngineManager
	Supervisor    Supervisor
	Snapshotter   Snapshotter
	Loader        DumpLoader
	Hooks         *EngineDaemonHooks
	// Warn optionally receives messages about things that went wrong without
	// making a command fail, such as files that could not be deleted.
	Warn func(msg string)

	running sync.Map // the IDs of the sandboxes of RunEphemeral, by name, while onReady works

	// Optional overrides for deterministic testing.
	Now                  func() time.Time
	EnsureTemplate       func(ctx context.Context, layout sandbox.Layout, driver engine.Driver, basedir string, spec sandbox.EngineSpec, cfg engine.TemplateConfig) (string, error)
	CloneDir             func(ctx context.Context, srcDir, dstDir string) (snapshot.CloneStats, error)
	CoWBackendName       func(dir string) string
	AvailableRAMMB       func() (int64, error)
	ProbeFSCaseSensitive func(dir string) (bool, error)
	DriverFor            func(family string) (engine.Driver, error)
}

// UpOptions configures Manager.Up. Unset fields stay empty, so attaching to an
// existing sandbox or restarting it causes no conflict with its settings;
// prepareFreshArtifacts puts in the defaults for a new one.
type UpOptions struct {
	Name       string
	ProjectDir string
	Engine     string
	EngineDir  string
	// DefaultEngine supplies a fallback engine spec (e.g. from DBBOX_ENGINE /
	// config) applied ONLY during fresh creation or --recreate when Engine is
	// empty. It is never applied as an explicit flag change on existing sandboxes.
	DefaultEngine string
	// DefaultEngineDir supplies a fallback engine basedir from DBBOX_ENGINE_DIR,
	// applied ONLY during fresh creation or --recreate when EngineDir is empty. It is
	// never applied to existing sandboxes, see also engineForNew.
	DefaultEngineDir string
	FromDump         string
	EvidencePath     string
	Database         string
	Port             int
	RAM              string
	CPUs             int
	MinFreeRAMMB     int
	SQLMode          string
	Timezone         string
	LCTN             *int
	BootTimeout      string
	TTL              string
	IdleTTL          string
	Ephemeral        bool
	Recreate         bool
	Force            bool
	SnapAfterLoad    string
	AllowUnmasked    bool
	NoScan           bool
	KeepOnError      bool
	Offline          bool
	// Stdin optionally overrides os.Stdin when FromDump == "-".
	Stdin io.Reader
	// OnEphemeralReady optionally runs while an Ephemeral Up instance is live.
	OnEphemeralReady func(UpResult) error
	// In a sandbox that exists, a zero Port, CPUs or MinFreeRAMMB and an empty SQLMode
	// change nothing unless the caller has given them: then they remove the setting.
	PortGiven, CPUsGiven, MinFreeRAMGiven, SQLModeGiven bool
}

// DefaultsFromEnv reads what the user wants for new sandboxes.
func (o *UpOptions) DefaultsFromEnv(getenv func(string) string) {
	o.DefaultEngine = getenv("DBBOX_ENGINE")
	o.DefaultEngineDir = getenv(engineDirVariable)
}

// UpResult summarizes a live or newly booted sandbox instance.
type UpResult struct {
	Sandbox
	Action       UpAction
	Instance     sandbox.Instance
	RuntimeState sandbox.RuntimeState
	BootMS       int64
	LoadMS       int64
	Warnings     []string
}

// UpAction tells what Up had to do.
type UpAction string

const (
	UpCreated   UpAction = "created"
	UpStarted   UpAction = "started"
	UpAttached  UpAction = "attached" // it was running already
	UpRecreated UpAction = "recreated"
)

// DownOptions configures Manager.Down.
type DownOptions struct {
	Name         string
	ProjectDir   string
	All          bool
	Remove       bool
	Force        bool
	SlowShutdown bool
	// Timeout is how long Down waits for a server to end, 60 seconds if it is zero.
	// With Force the server is killed after that.
	Timeout time.Duration
}

// DownResult reports which sandboxes were stopped and/or removed.
type DownResult struct {
	Stopped []string `json:"stopped,omitempty"`
	Removed []string `json:"removed,omitempty"`
	// Failed has what went wrong with All. Down goes on with the other sandboxes.
	Failed []DownFailure `json:"-"`
}

// DownFailure is a sandbox that could not be stopped or removed.
type DownFailure struct {
	Name string
	Err  error
}

// InstanceSummary summarizes a registered sandbox for Manager.List.
type InstanceSummary struct {
	Sandbox
	Instance     sandbox.Instance
	RuntimeState sandbox.RuntimeState
}

// InstanceDetail provides full redacted status and snapshot metadata for
// Manager.Inspect.
type InstanceDetail struct {
	Sandbox
	Instance     sandbox.Instance
	RuntimeState sandbox.RuntimeState
	Snapshots    []sandbox.SnapshotMeta
}

// DSNOptions configures Manager.DSN.
type DSNOptions struct {
	Name         string
	Role         sandbox.Role
	Format       string
	WithPassword bool
}

// DSNResult holds a formatted DSN string and credential hygiene metadata.
type DSNResult struct {
	Formatted       string       `json:"formatted"`
	Role            sandbox.Role `json:"role"`
	Format          string       `json:"format"`
	Redacted        bool         `json:"redacted"`
	CredentialsFile string       `json:"credentials_file"`
	Hint            string       `json:"hint,omitempty"`
}

// SQLClientSpec describes a hardened mysql/mariadb client invocation for
// interactive or file-based SQL execution. Callers must call Cleanup after the
// client process exits.
type SQLClientSpec struct {
	Binary       string
	Args         []string
	Env          []string
	DefaultsFile string
	Cleanup      func()
}

// RunOptions configures Manager.RunEphemeral.
type RunOptions struct {
	UpOptions
	Role sandbox.Role
}

// New resolves the sandbox layout and wires default EngineManager, Supervisor,
// Snapshotter, and Loader components.
func New(opts sandbox.Options) (*Manager, error) {
	layout, err := sandbox.ResolveLayout(opts)
	if err != nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "resolve sandbox directory layout", err)
	}
	if err := sandbox.CheckStateVersion(layout); err != nil {
		return nil, err
	}
	sandbox.CreateHome(layout)

	selfCmd, watchCmd, err := resolveSelfAndWatchCmds(opts.SelfCmd)
	if err != nil {
		return nil, err
	}

	engMgr := &engine.Manager{Layout: layout, Offline: opts.Offline, MirrorURL: opts.MirrorURL, Progress: opts.Progress}
	hooks := &EngineDaemonHooks{
		Layout:        layout,
		EngineManager: engMgr,
	}

	mgr := &Manager{
		Layout:               layout,
		Options:              opts,
		EngineManager:        engMgr,
		Loader:               loader.New(opts.LoadGate),
		Hooks:                hooks,
		Now:                  func() time.Time { return time.Now().UTC() },
		EnsureTemplate:       engine.EnsureGoldenTemplate,
		CloneDir:             snapshot.CloneDir,
		CoWBackendName:       snapshot.BackendName,
		AvailableRAMMB:       procinfo.AvailableRAMMB,
		ProbeFSCaseSensitive: sandbox.ProbeFSCaseSensitive,
		DriverFor:            engine.DriverFor,
	}

	supMgr := &supervisor.Manager{
		Layout:   layout,
		SelfCmd:  selfCmd,
		WatchCmd: watchCmd,
		Hooks:    hooks,
		Progress: opts.Progress,
		Warn:     func(msg string) { mgr.warn(msg) },
		ReconcileIntent: func(instDir string) error {
			if mgr.Snapshotter != nil {
				return mgr.Snapshotter.ReconcileRestoreIntent(instDir)
			}
			return snapshot.ReconcileRestoreIntent(instDir)
		},
	}
	mgr.Supervisor = supMgr

	snapMgr := &snapshot.Manager{
		Layout:   layout,
		Progress: opts.Progress,
		Warn:     func(msg string) { mgr.warn(msg) },
		Status: func(ctx context.Context, inst sandbox.Instance) (sandbox.RuntimeState, error) {
			return mgr.Supervisor.Status(ctx, inst)
		},
		Stop: func(ctx context.Context, inst sandbox.Instance, fast bool) error {
			return mgr.Supervisor.Stop(ctx, inst, supervisor.StopOpts{Fast: fast, Timeout: slowStopTimeout})
		},
		Restart: mgr.restart,
		ReleasePort: func(ctx context.Context, inst sandbox.Instance, portNum int) error {
			return mgr.Supervisor.ReleasePort(ctx, portNum, inst.ID)
		},
	}
	mgr.Snapshotter = snapMgr

	return mgr, nil
}

func resolveSelfAndWatchCmds(selfCmd []string) (self, watch []string, err error) {
	if len(selfCmd) == 0 {
		return []string{"__supervise"}, []string{"__watch"}, nil
	}
	self = make([]string, len(selfCmd))
	for i, arg := range selfCmd {
		if strings.TrimSpace(arg) == "" || strings.ContainsAny(arg, " \t\r\n") {
			return nil, nil, sandbox.NewExitError(
				sandbox.ExitUsage,
				fmt.Sprintf("invalid SelfCmd element %q at index %d: must be a non-empty token without whitespace", arg, i),
				nil,
			)
		}
		self[i] = arg
	}
	watch = append([]string(nil), self...)
	last := watch[len(watch)-1]
	switch {
	case last == "__supervise":
		watch[len(watch)-1] = "__watch"
	case last == "__sandbox-supervise":
		watch[len(watch)-1] = "__sandbox-watch"
	case strings.HasSuffix(last, "supervise"):
		watch[len(watch)-1] = strings.TrimSuffix(last, "supervise") + "watch"
	default:
		watch = append(watch, "__watch")
	}
	return self, watch, nil
}

// Up creates, attaches to, restarts, or recreates a local sandbox according to
// the 7-step lifecycle and non-nested locking contract.
func (m *Manager) Up(ctx context.Context, opts UpOptions) (UpResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := supervisor.RefuseInChild(); err != nil {
		return UpResult{}, err
	}

	fsCaseSensitive, resolvedLCTN, err := m.validateUpOptions(opts)
	if err != nil {
		return UpResult{}, err
	}

	projectDir := resolveProjectDir(opts.ProjectDir)

	if opts.Ephemeral {
		var captured UpResult
		runErr := m.RunEphemeral(ctx, RunOptions{
			UpOptions: opts,
			Role:      sandbox.RoleRW,
		}, func(res UpResult, _ []string) error {
			captured = res
			if opts.OnEphemeralReady != nil {
				return opts.OnEphemeralReady(res)
			}
			<-ctx.Done()
			return ctx.Err()
		})
		return captured, runErr
	}

	name, nameInferred, err := resolveInstanceName(opts.Name, projectDir)
	if err != nil {
		return UpResult{}, err
	}

	if err := m.checkMinFreeRAM(opts.MinFreeRAMMB); err != nil {
		return UpResult{}, err
	}

	for again := 0; ; again++ {
		res, gone, err := m.upNamed(ctx, name, nameInferred, projectDir, opts, fsCaseSensitive, resolvedLCTN)
		if !gone || again == maxUpAgain || ctx.Err() != nil {
			return res, err
		}
	}
}

// upNamed is Up for a sandbox with a name. gone tells that another command has removed
// the sandbox after this one had found it.
func (m *Manager) upNamed(
	ctx context.Context,
	name string,
	nameInferred bool,
	projectDir string,
	opts UpOptions,
	fsCaseSensitive bool,
	resolvedLCTN int,
) (res UpResult, gone bool, err error) {
	ctx, nameLock, err := m.lockName(ctx, name)
	if err != nil {
		return UpResult{}, false, err
	}
	defer func() { _ = nameLock.Release() }()

	// Inspect whether a named instance already exists (brief Tier 1 read only).
	existingInst, exists, err := m.lookupNamedInstance(ctx, name, true)
	if err != nil {
		return UpResult{}, false, err
	}

	if exists {
		// Cross-directory CWD basename collision guard (applies to attach, restart, and recreate).
		if nameInferred {
			if err := sandbox.CheckProjectDirCollision(existingInst, projectDir); err != nil {
				return UpResult{}, false, err
			}
		}

		if !opts.Recreate {
			if existingInst.LoadState == sandbox.LoadStateLoading {
				return UpResult{}, false, sandbox.NewExitErrorWithHint(
					sandbox.ExitRuntime,
					fmt.Sprintf("the dump of sandbox %q is not completely loaded: a load is still running or was interrupted", name),
					"pass --recreate to build it again, with --from to load the dump",
					nil,
				).Because(sandbox.ReasonNotLoaded)
			}
			_ = nameLock.Release()
			res, err := m.upExisting(ctx, existingInst, opts)
			return res, sandbox.ReasonOf(err) == sandbox.ReasonNotFound, err
		}

		res, err := m.upRecreate(ctx, existingInst, name, projectDir, nameInferred, opts, fsCaseSensitive, resolvedLCTN)
		return res, false, err
	}

	res, err = m.upCreateFresh(ctx, name, projectDir, opts, fsCaseSensitive, resolvedLCTN, false)
	return res, false, err
}

// lockedName is the context key for a name whose lock the command holds.
type lockedName string

// lockName waits for the lock of a sandbox name, so that one command creates the
// sandbox and the others find it. The lock comes before all others. The returned
// context tells an Up that a LoadGate calls that it would wait for itself.
func (m *Manager) lockName(ctx context.Context, name string) (context.Context, *flock.FileLock, error) {
	path := m.Layout.NameLockPath(name)
	key := lockedName(path)
	if ctx.Value(key) != nil {
		return ctx, nil, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("the load gate can't start sandbox %q: it is asked while this sandbox is being created", name),
			nil,
		).Because(sandbox.ReasonBusy)
	}
	done := waiting.NoteFunc(m.Options.Progress, func() string {
		return fmt.Sprintf("waiting for process %d, which creates sandbox %q", flock.Holder(path), name)
	})
	lock, err := flock.Acquire(ctx, path)
	done()
	if err != nil {
		return ctx, nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("wait for another command that creates sandbox %q", name), err)
	}
	_ = lock.WriteHolderInfo(os.Getpid())
	return context.WithValue(ctx, key, true), lock, nil
}

func (m *Manager) validateUpOptions(opts UpOptions) (fsCaseSensitive bool, resolvedLCTN int, err error) {
	// Mutually exclusive flag checks.
	if opts.Ephemeral {
		if hasPositiveDuration(opts.TTL) || hasPositiveDuration(opts.IdleTTL) {
			return false, 0, sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				"--ephemeral cannot be combined with --ttl or --idle-ttl",
				"remove --ttl/--idle-ttl for ephemeral sandboxes, or omit --ephemeral for a detached named sandbox",
				nil,
			)
		}
		if opts.Recreate {
			return false, 0, sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				"--ephemeral cannot be combined with --recreate",
				"ephemeral sandboxes are always created fresh",
				nil,
			)
		}
		if strings.TrimSpace(opts.SnapAfterLoad) != "" {
			return false, 0, sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				"--ephemeral cannot be combined with --snap-after-load",
				"use a named sandbox to persist snapshots",
				nil,
			)
		}
		if opts.KeepOnError {
			return false, 0, sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				"--keep-on-error cannot be combined with --ephemeral",
				"omit --ephemeral to inspect a failed sandbox directory after an error",
				nil,
			)
		}
	}

	if strings.TrimSpace(opts.EvidencePath) != "" && strings.TrimSpace(opts.FromDump) == "" {
		return false, 0, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"--evidence requires --from",
			"pass --from <dump.sql[.gz]> alongside --evidence",
			nil,
		)
	}

	if opts.Name != "" {
		if err := sandbox.ValidateName(opts.Name); err != nil {
			return false, 0, err
		}
	}
	if opts.Database != "" {
		if err := sandbox.ValidateDBName(opts.Database); err != nil {
			return false, 0, err
		}
	}
	if opts.Timezone != "" {
		if err := sandbox.ValidateTimezone(opts.Timezone); err != nil {
			return false, 0, err
		}
	}
	if opts.Engine != "" {
		if _, err := sandbox.ValidateEngineSpec(opts.Engine); err != nil {
			return false, 0, err
		}
	}
	if opts.RAM != "" {
		if _, err := sandbox.ValidateRAMSize(opts.RAM); err != nil {
			return false, 0, err
		}
	}
	if opts.Port != 0 {
		if err := sandbox.ValidatePort(opts.Port); err != nil {
			return false, 0, err
		}
	}
	if err := checkCPUs(opts.CPUs); err != nil {
		return false, 0, err
	}
	if opts.MinFreeRAMMB < 0 {
		return false, 0, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid --min-free-ram %d: must be >= 0", opts.MinFreeRAMMB), nil)
	}
	if opts.SnapAfterLoad != "" {
		if err := sandbox.ValidateSnapshotName(opts.SnapAfterLoad); err != nil {
			return false, 0, err
		}
	}
	if err := validateDurationFlag("--boot-timeout", opts.BootTimeout, false); err != nil {
		return false, 0, err
	}
	if err := validateDurationFlag("--ttl", opts.TTL, true); err != nil {
		return false, 0, err
	}
	if err := validateDurationFlag("--idle-ttl", opts.IdleTTL, true); err != nil {
		return false, 0, err
	}

	fsCaseSensitive, err = m.probeFSCaseSensitive(m.Layout.StateDir)
	if err != nil {
		return false, 0, sandbox.NewExitError(sandbox.ExitRuntime, "probe host filesystem case-sensitivity", err)
	}
	resolvedLCTN, err = sandbox.DefaultAndValidateLCTN(opts.LCTN, fsCaseSensitive)
	if err != nil {
		return false, 0, err
	}
	return fsCaseSensitive, resolvedLCTN, nil
}

func (m *Manager) upExisting(ctx context.Context, existing sandbox.Instance, opts UpOptions) (UpResult, error) {
	if err := checkImmutableFlagConflicts(existing, opts); err != nil {
		return UpResult{}, err
	}

	// Validate explicit --engine-dir offline BEFORE touching instance.json so
	// inaccessible or wrong-family overrides fail closed with ExitUsage (2).
	var validatedEngineDir string
	if dir := strings.TrimSpace(opts.EngineDir); dir != "" {
		resolved, err := m.resolveEngine(ctx, sandbox.EngineSpec{
			Family:  existing.Engine,
			Version: existing.Version,
		}, dir, true)
		if err != nil {
			return UpResult{}, err
		}
		if resolved.Spec.Family != "" && resolved.Spec.Family != existing.Engine {
			return UpResult{}, sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				fmt.Sprintf("engine family mismatch: --engine-dir %q provides %s, but sandbox %q uses %s", dir, resolved.Spec.Family, existing.Name, existing.Engine),
				fmt.Sprintf("point --engine-dir at a %s installation or pass --recreate", existing.Engine),
				nil,
			)
		}
		if err := checkSameSeries(existing, resolved); err != nil {
			return UpResult{}, err
		}
		validatedEngineDir = firstNonEmpty(resolved.BaseDir, filepath.Clean(dir))
	}

	rt, err := m.Supervisor.Status(ctx, existing)
	if err != nil {
		return UpResult{}, err
	}

	// Idempotent attach when already running.
	if rt.State == sandbox.StateRunning && rt.StopRequestedAt == nil {
		if res, err := m.attach(ctx, existing, rt, opts); !errors.Is(err, errNotRunning) {
			return res, err
		}
	}

	if err := m.repairEngine(ctx, existing, opts); err != nil {
		return UpResult{}, err
	}
	nextStart := existing
	nextStart.EngineDir = firstNonEmpty(validatedEngineDir, existing.EngineDir)
	version, err := m.versionForStart(ctx, nextStart, opts.Engine)
	if err != nil {
		return UpResult{}, err
	}

	// Stopped or crashed: acquire Tier 2 instance.lock, reconcile intent, apply
	// mutable flags, persist instance.json, RELEASE instance.lock, then boot.
	instDir := m.Layout.InstanceDir(existing.ID)
	ilock, refreshed, err := m.waitForInstanceLock(ctx, existing)
	if err != nil {
		return UpResult{}, err
	}
	existing = refreshed

	lockReleased := false
	defer func() {
		if !lockReleased {
			_ = ilock.Release()
		}
	}()

	if err := m.reconcileIntent(instDir); err != nil {
		return UpResult{}, err
	}

	existing, err = sandbox.ReadInstance(m.Layout.InstanceJSONPath(existing.ID))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return UpResult{}, unknownSandbox(existing.Name, err)
		}
		return UpResult{}, err
	}

	rt, err = m.Supervisor.Status(ctx, existing)
	if err != nil {
		return UpResult{}, err
	}
	if rt.State == sandbox.StateRunning && rt.StopRequestedAt == nil {
		lockReleased = true
		_ = ilock.Release()
		res, err := m.attach(ctx, existing, rt, opts)
		if errors.Is(err, errNotRunning) {
			return m.upExisting(ctx, existing, opts)
		}
		return res, err
	}
	if rt.State == sandbox.StateRunning {
		// An earlier command has asked it to stop and has not waited for the end.
		stopErr := m.Supervisor.Stop(ctx, existing, supervisor.StopOpts{Fast: true, Timeout: slowStopTimeout})
		if stopErr != nil {
			if rt, err = m.Supervisor.Status(ctx, existing); err != nil || rt.State == sandbox.StateRunning {
				return UpResult{}, stopErr
			}
		}
	}

	var extraWarnings []string
	if rt.State == sandbox.StateCrashed {
		note := "the server was not shut down cleanly last time and repairs its data now"
		if rt.LastCrashSummary != "" {
			note += ": " + rt.LastCrashSummary
		}
		extraWarnings = append(extraWarnings, note)
	}

	mutableOpts := opts
	if validatedEngineDir != "" {
		mutableOpts.EngineDir = validatedEngineDir
	}
	before := existing
	applyMutableUpFlags(&existing, mutableOpts, m.now())
	if version != existing.Version {
		extraWarnings = append(extraWarnings, versionChanged(existing, version))
		existing.Version = version
	}
	if err := sandbox.WriteInstance(m.Layout.InstanceJSONPath(existing.ID), existing); err != nil {
		return UpResult{}, err
	}

	preferredPort := existing.LastPort
	if opts.Port > 0 {
		preferredPort = opts.Port
	} else if existing.PinnedPort > 0 {
		preferredPort = existing.PinnedPort
	}

	// Strictly release Tier 2 instance.lock BEFORE spawning detached supervisor.
	lockReleased = true
	if err := ilock.Release(); err != nil {
		return UpResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "release sandbox lock before restart", err)
	}

	logPath := m.Layout.ErrorLogPath(existing.ID)
	logBefore := fileSize(logPath)
	bootStart := m.now()
	newRT, err := m.Supervisor.StartDetached(ctx, existing, preferredPort)
	if err != nil {
		if ctx.Err() == nil && fileSize(logPath) != logBefore {
			logtail.Print(m.Options.Progress, logPath)
		}
		err = explainSQLMode(err, existing, before.SQLMode != existing.SQLMode, logPath, logBefore)
		m.undoSettings(before, existing)
		return UpResult{}, err
	}
	bootMS := nonNegativeMS(m.now().Sub(bootStart))

	if refreshed, rerr := sandbox.ReadInstance(m.Layout.InstanceJSONPath(existing.ID)); rerr == nil {
		existing = refreshed
	}
	// Another command may have been faster and started the server with other settings.
	extraWarnings = append(extraWarnings, m.settingsNotInUse(existing, newRT, opts)...)

	return m.buildUpResult(existing, newRT, bootMS, 0, UpStarted, "", extraWarnings)
}

func (m *Manager) upRecreate(
	ctx context.Context,
	existing sandbox.Instance,
	name, projectDir string,
	nameInferred bool,
	opts UpOptions,
	fsCaseSensitive bool,
	resolvedLCTN int,
) (UpResult, error) {
	// Pre-check snapshots before running Pass 1 / engine resolution so recreating
	// a snapshotted instance without --force fails fast with ExitUsage (2).
	if err := m.checkRecreateSnapshotsAllowed(ctx, existing, opts.Force); err != nil {
		return UpResult{}, err
	}

	// Run Step 2 (dump existence/readability + Pass 1 LoadGate) and Step 3
	// (Engine + Golden Template) BEFORE tearing down the existing instance so
	// early validation/policy/network failures leave the existing sandbox intact.
	prep, err := m.prepareFreshArtifacts(ctx, opts, fsCaseSensitive, resolvedLCTN)
	if err != nil {
		return UpResult{}, err
	}

	// Re-lookup name AFTER prepareFreshArtifacts in case another command removed
	// or replaced the instance while Pass 1 / engine download / template init ran.
	current, exists, err := m.lookupNamedInstance(ctx, name, false)
	if err != nil {
		return UpResult{}, err
	}
	if !exists {
		return m.executeFreshCreation(ctx, name, projectDir, opts, prep, true)
	}
	if nameInferred && current.ID != existing.ID {
		if err := sandbox.CheckProjectDirCollision(current, projectDir); err != nil {
			return UpResult{}, err
		}
	}
	existing = current

	// Tear down existing instance under Tier 2 instance.lock.
	instDir := m.Layout.InstanceDir(existing.ID)
	ilock, refreshed, err := acquireExistingInstanceLock(ctx, m.Layout, existing.ID, existing.Name)
	if err != nil {
		if errors.Is(err, errInstanceRemovedConcurrently) {
			return m.executeFreshCreation(ctx, name, projectDir, opts, prep, true)
		}
		return UpResult{}, err
	}
	existing = refreshed

	if err := m.reconcileIntent(instDir); err != nil {
		_ = ilock.Release()
		return UpResult{}, err
	}
	if m.Snapshotter != nil {
		snaps, serr := m.Snapshotter.List(instDir)
		if serr != nil {
			_ = ilock.Release()
			return UpResult{}, serr
		}
		if len(snaps) > 0 && !opts.Force {
			_ = ilock.Release()
			return UpResult{}, sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				fmt.Sprintf("cannot recreate sandbox %q: %d snapshot(s) exist", existing.Name, len(snaps)),
				"pass --force alongside --recreate to wipe existing snapshots",
				nil,
			)
		}
	}

	rt, err := m.Supervisor.Status(ctx, existing)
	if err != nil {
		_ = ilock.Release()
		return UpResult{}, err
	}
	if rt.State == sandbox.StateRunning {
		if err := m.Supervisor.Stop(ctx, existing, supervisor.StopOpts{Fast: true, Force: opts.Force, Delete: true}); err != nil {
			_ = ilock.Release()
			return UpResult{}, err
		}
	}
	if err := m.removeInstance(ctx, existing.ID, ilock); err != nil {
		return UpResult{}, err
	}

	res, err := m.executeFreshCreation(ctx, name, projectDir, opts, prep, true)
	if err != nil {
		return res, sandbox.WrapExitError(fmt.Sprintf("the old sandbox %q was removed, but the new one could not be created", name), err)
	}
	return res, nil
}

type freshPrep struct {
	spec       sandbox.EngineSpec
	driver     engine.Driver
	resolved   engine.ResolvedEngine
	engineDir  string // the folder of the server if the user has given it
	version    string
	database   string
	ram        string
	timezone   string
	bootTO     string
	lctn       int
	tplDataDir string
	// oldTemplate is when an earlier command made the template, or zero.
	oldTemplate time.Time
	gateResult  sandbox.GateResult
	// checkedDump is the dump file as it was before the LoadGate was asked, or nil.
	checkedDump os.FileInfo
}

func (m *Manager) upCreateFresh(
	ctx context.Context,
	name, projectDir string,
	opts UpOptions,
	fsCaseSensitive bool,
	resolvedLCTN int,
	recreated bool,
) (UpResult, error) {
	prep, err := m.prepareFreshArtifacts(ctx, opts, fsCaseSensitive, resolvedLCTN)
	if err != nil {
		return UpResult{}, err
	}
	return m.executeFreshCreation(ctx, name, projectDir, opts, prep, recreated)
}

func (m *Manager) prepareFreshArtifacts(
	ctx context.Context,
	opts UpOptions,
	fsCaseSensitive bool,
	resolvedLCTN int,
) (freshPrep, error) {
	engineSpecStr := firstNonEmpty(opts.Engine, opts.DefaultEngine, defaultEngineSpec)
	spec, err := sandbox.ValidateEngineSpec(engineSpecStr)
	if err != nil {
		return freshPrep{}, err
	}
	driver, err := m.driverFor(spec.Family)
	if err != nil {
		return freshPrep{}, err
	}

	dbName := firstNonEmpty(opts.Database, defaultDatabase)
	ram := firstNonEmpty(opts.RAM, defaultRAM)
	tz := firstNonEmpty(opts.Timezone, defaultTimezone)
	bootTO := firstNonEmpty(opts.BootTimeout, defaultBootTimeout)

	compatInst := sandbox.Instance{
		Engine:   spec.Family,
		Version:  spec.Version,
		Database: dbName,
		LCTN:     resolvedLCTN,
		RAM:      ram,
		Timezone: tz,
	}
	if err := driver.ValidateHostCompat(compatInst, fsCaseSensitive); err != nil {
		return freshPrep{}, err
	}
	if spec.Family == "mysql" {
		for _, dir := range []string{m.Layout.StateDir, m.Layout.CacheDir} {
			if err := sandbox.CheckPlainPath(dir); err != nil {
				return freshPrep{}, err
			}
		}
	}

	// Step 2: Pre-validate --from existence & readability + Pass 1 LoadGate
	// BEFORE engine resolution, tearing down --recreate, or touching names.json.
	var gateRes sandbox.GateResult
	var checkedDump os.FileInfo
	if opts.FromDump != "" {
		if opts.FromDump != "-" {
			lowerDump := strings.ToLower(opts.FromDump)
			if strings.HasSuffix(lowerDump, ".zst") || strings.HasSuffix(lowerDump, ".zstd") {
				return freshPrep{}, sandbox.NewExitErrorWithHint(
					sandbox.ExitUsage,
					"zstd (.zst) dumps are not supported",
					"decompress the dump to .sql or .sql.gz before loading",
					nil,
				)
			}
			fi, statErr := os.Stat(opts.FromDump)
			if statErr != nil {
				return freshPrep{}, sandbox.NewExitError(
					sandbox.ExitRuntime,
					fmt.Sprintf("dump file %q is missing or inaccessible", opts.FromDump),
					statErr,
				)
			}
			if fi.IsDir() {
				return freshPrep{}, sandbox.NewExitErrorWithHint(
					sandbox.ExitUsage,
					fmt.Sprintf("dump path %q is a directory, not a file", opts.FromDump),
					"pass a readable .sql or .sql.gz file to --from",
					nil,
				)
			}
			// Closing a pipe again would end the program that writes into it.
			if fi.Mode().IsRegular() {
				f, openErr := os.Open(opts.FromDump)
				if openErr == nil && m.Options.LoadGate != nil {
					// Not fi: on Windows that looks for the file by its name again when it
					// is compared.
					checkedDump, openErr = f.Stat()
				}
				if openErr != nil {
					return freshPrep{}, sandbox.NewExitError(
						sandbox.ExitRuntime,
						fmt.Sprintf("dump file %q is not readable", opts.FromDump),
						openErr,
					)
				}
				_ = f.Close()
			}
		}

		gateRes, err = m.Loader.Inspect(ctx, opts.FromDump, sandbox.GateOptions{
			EvidencePath:  opts.EvidencePath,
			AllowUnmasked: opts.AllowUnmasked,
			NoScan:        opts.NoScan,
		})
		if err != nil {
			return freshPrep{}, err
		}
	}

	// Step 3: Resolve engine binary + ensure golden template (Tier 3 cache locks).
	resolved, given, err := m.engineForNew(ctx, spec, opts)
	if err != nil {
		return freshPrep{}, err
	}
	engineDir := ""
	if given {
		engineDir = resolved.BaseDir
	}
	version := firstNonEmpty(resolved.Spec.Version, spec.Version)

	templateStart := time.Now()
	tplDataDir, err := m.ensureTemplate(ctx, m.Layout, driver, resolved.BaseDir, sandbox.EngineSpec{
		Family:  resolved.Spec.Family,
		Version: version,
	}, engine.TemplateConfig{
		LCTN:    resolvedLCTN,
		Version: version,
	})
	if err != nil {
		return freshPrep{}, err
	}

	return freshPrep{
		spec:        spec,
		driver:      driver,
		resolved:    resolved,
		engineDir:   engineDir,
		version:     version,
		database:    dbName,
		ram:         ram,
		timezone:    tz,
		bootTO:      bootTO,
		lctn:        resolvedLCTN,
		tplDataDir:  tplDataDir,
		oldTemplate: oldTemplate(tplDataDir, templateStart),
		gateResult:  gateRes,
		checkedDump: checkedDump,
	}, nil
}

func (m *Manager) executeFreshCreation(
	ctx context.Context,
	name, projectDir string,
	opts UpOptions,
	prep freshPrep,
	recreated bool,
) (UpResult, error) {
	ownerID, err := sandbox.GenerateSecretHex()
	if err != nil {
		return UpResult{}, sandbox.NewExitError(sandbox.ExitStateIO, "generate owner ID", err)
	}
	creds, err := sandbox.GenerateCredentials()
	if err != nil {
		return UpResult{}, sandbox.NewExitError(sandbox.ExitStateIO, "generate sandbox credentials", err)
	}

	// Step 4: Acquire Tier 1 global.lock -> acquire Tier 2 instance.lock of a new
	// ID (strictly Tier 1 -> Tier 2!) -> create <inst> -> register name -> release
	// global.lock immediately while holding instance.lock.
	glock, err := flock.Acquire(ctx, m.Layout.GlobalLockPath())
	if err != nil {
		return UpResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "acquire global lock for sandbox creation", err)
	}
	_ = glock.WriteHolderInfo(os.Getpid())

	namesReg, err := readOrInitNamesRegistry(m.Layout.NamesPath())
	if err != nil {
		_ = glock.Release()
		return UpResult{}, err
	}
	if existingID, taken := namesReg.Names[name]; taken {
		if !isDangling(m.Layout, existingID) {
			_ = glock.Release()
			if exists, exErr := sandbox.InstanceExists(m.Layout, existingID); !exists && exErr == nil {
				return UpResult{}, sandbox.NewExitErrorWithHint(
					sandbox.ExitUsage,
					fmt.Sprintf("sandbox creation already in progress for %q", name),
					"wait for the concurrent creation to complete or pass a different --name",
					nil,
				).Because(sandbox.ReasonBusy)
			}
			return UpResult{}, sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				fmt.Sprintf("sandbox %q already exists", name),
				"use a different --name or pass --recreate",
				nil,
			).Because(sandbox.ReasonExists)
		}
		delete(namesReg.Names, name)
	}

	id, ilock, err := m.lockNewInstanceID()
	if err != nil {
		_ = glock.Release()
		return UpResult{}, err
	}
	instDir := m.Layout.InstanceDir(id)
	if err := sandbox.EnsureOwnerOnlyDir(instDir); err != nil {
		_ = glock.Release()
		_ = m.removeInstance(context.Background(), id, ilock)
		return UpResult{}, sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("create sandbox directory %q", instDir), err)
	}

	namesReg.Names[name] = id
	if err := sandbox.WriteNamesRegistry(m.Layout.NamesPath(), namesReg); err != nil {
		_ = glock.Release()
		_ = m.removeInstance(context.Background(), id, ilock)
		return UpResult{}, err
	}

	// Release Tier 1 global.lock immediately while holding Tier 2 instance.lock.
	if err := glock.Release(); err != nil {
		_ = m.removeInstance(context.Background(), id, ilock)
		return UpResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "release global lock after registration", err)
	}

	now := m.now()
	inst := sandbox.Instance{
		SchemaVersion: sandbox.StateSchemaVersion,
		ID:            id,
		Name:          name,
		ProjectDir:    projectDir,
		Engine:        prep.resolved.Spec.Family,
		Version:       prep.version,
		EngineDir:     prep.engineDir,
		Database:      prep.database,
		LCTN:          prep.lctn,
		RAM:           prep.ram,
		CPUs:          opts.CPUs,
		MinFreeRAMMB:  opts.MinFreeRAMMB,
		SQLMode:       opts.SQLMode,
		Timezone:      prep.timezone,
		PinnedPort:    opts.Port,
		BootTimeout:   prep.bootTO,
		TTL:           opts.TTL,
		IdleTTL:       opts.IdleTTL,
		Ephemeral:     false,
		Provenance:    initialProvenance(opts),
		LoadState:     initialLoadState(opts),
		OwnerID:       ownerID,
		Bootstrapped:  false,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	cloneStats, initErr := m.populateInstanceDir(ctx, inst, creds, prep.tplDataDir)
	if initErr != nil {
		_ = m.removeInstance(context.Background(), id, ilock)
		return UpResult{}, initErr
	}

	// Strictly release Tier 2 instance.lock BEFORE spawning detached supervisor.
	if err := ilock.Release(); err != nil {
		return UpResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "release sandbox lock before boot", err)
	}

	// Step 5: Boot via detached supervisor.
	bootStart := m.now()
	var rt sandbox.RuntimeState
	bootErr := m.startFirst(ctx, inst, prep, func() (err error) {
		rt, err = m.Supervisor.StartDetached(ctx, inst, opts.Port)
		return err
	})
	if bootErr != nil {
		return UpResult{}, m.creationFailed(ctx, inst, opts, bootErr)
	}
	bootMS := nonNegativeMS(m.now().Sub(bootStart))

	if refreshed, rerr := sandbox.ReadInstance(m.Layout.InstanceJSONPath(inst.ID)); rerr == nil {
		inst = refreshed
	}

	// Step 6: Optional --from dump load (Pass 2 sanitizer + Pass 3 client exec).
	var loadMS int64
	var loadWarnings []string
	if opts.FromDump != "" {
		loadStart := m.now()
		var loadErr error
		loadWarnings, loadErr = m.loadDumpIntoInstance(ctx, inst, rt, creds, prep, opts)
		loadMS = nonNegativeMS(m.now().Sub(loadStart))
		if loadErr != nil {
			return UpResult{}, m.creationFailed(ctx, inst, opts, loadErr)
		}

		// Record verified/scanned provenance under Tier 2 instance.lock.
		prov := prep.gateResult.Provenance
		if prov == "" {
			prov = sandbox.ProvenanceUnverifiedLocal
		}
		if err := m.finishLoad(ctx, inst.ID, prov, &inst); err != nil {
			return UpResult{}, m.creationFailed(ctx, inst, opts, err)
		}
	}

	// Step 7: Optional --snap-after-load.
	if opts.SnapAfterLoad != "" {
		snapRes, snapErr := m.SnapSave(ctx, inst.Name, snapshot.SaveOptions{
			Name: opts.SnapAfterLoad,
		})
		if snapErr != nil {
			return UpResult{}, snapErr
		}
		if snapRes.RuntimeState != nil {
			rt = *snapRes.RuntimeState
		}
		if refreshed, rerr := sandbox.ReadInstance(m.Layout.InstanceJSONPath(inst.ID)); rerr == nil {
			inst = refreshed
		}
	}

	action := UpCreated
	if recreated {
		action = UpRecreated
	}
	return m.buildUpResult(inst, rt, bootMS, loadMS, action, cloneStats.Backend, loadWarnings)
}

func (m *Manager) populateInstanceDir(ctx context.Context, inst sandbox.Instance, creds sandbox.Credentials, tplDataDir string) (snapshot.CloneStats, error) {
	cloneStats, err := m.cloneTemplate(ctx, tplDataDir, m.Layout.DataDir(inst.ID))
	if err != nil {
		return snapshot.CloneStats{}, sandbox.NewExitError(sandbox.ExitRuntime, "clone golden template into sandbox datadir", err)
	}
	if err := sandbox.EnsureOwnerOnlyDir(m.Layout.TmpDir(inst.ID)); err != nil {
		return snapshot.CloneStats{}, sandbox.NewExitError(sandbox.ExitStateIO, "create sandbox tmp directory", err)
	}
	if err := sandbox.EnsureOwnerOnlyDir(m.Layout.LogsDir(inst.ID)); err != nil {
		return snapshot.CloneStats{}, sandbox.NewExitError(sandbox.ExitStateIO, "create sandbox logs directory", err)
	}
	if err := ensureReadOnlyEmptyDir(m.Layout.EmptyDir(inst.ID)); err != nil {
		return snapshot.CloneStats{}, sandbox.NewExitError(sandbox.ExitStateIO, "create sandbox empty directory", err)
	}
	if err := sandbox.WriteCredentials(m.Layout.CredentialsPath(inst.ID), creds); err != nil {
		return snapshot.CloneStats{}, err
	}
	if err := sandbox.WriteOwnerID(m.Layout.OwnerIDPath(inst.ID), inst.OwnerID); err != nil {
		return snapshot.CloneStats{}, err
	}
	if err := sandbox.WriteInstance(m.Layout.InstanceJSONPath(inst.ID), inst); err != nil {
		return snapshot.CloneStats{}, err
	}
	return cloneStats, nil
}

func (m *Manager) loadDumpIntoInstance(
	ctx context.Context,
	inst sandbox.Instance,
	rt sandbox.RuntimeState,
	creds sandbox.Credentials,
	prep freshPrep,
	opts UpOptions,
) (warnings []string, err error) {
	clientBin := strings.TrimSpace(prep.resolved.ClientBin)
	if clientBin == "" {
		clientBin, _ = prep.driver.ClientBinary(prep.resolved.BaseDir)
	}
	if clientBin == "" {
		return nil, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("bundled %s client binary not found under %q for --from dump load", inst.Engine, prep.resolved.BaseDir),
			"ensure the engine installation includes the mysql/mariadb client binary",
			nil,
		)
	}

	if w := m.Options.Progress; w != nil {
		fmt.Fprintln(w, loadingText(opts.FromDump))
	}

	sanOpts := loader.DefaultSanitizeOptions(inst.Database)
	sanOpts.SQLMode = inst.SQLMode

	req := loader.ClientLoadRequest{
		ClientBinary: clientBin,
		EngineFamily: inst.Engine,
		Host:         firstNonEmpty(rt.Host, "127.0.0.1"),
		Port:         rt.Port,
		Socket:       sandbox.ExistingSocket(rt.Socket),
		User:         firstNonEmpty(creds.RWUser, "dbbox_rw"),
		Password:     creds.RWPassword,
		Database:     inst.Database,
		TmpDir:       m.Layout.TmpDir(inst.ID),
		LogFilePath:  m.Layout.LoadLogPath(inst.ID),
		DumpPath:     opts.FromDump,
		Stdin:        opts.Stdin,
		Checked:      prep.checkedDump,

		SanitizeOptions:    sanOpts,
		MariaDBSandboxFlag: inst.Engine == "mariadb" && mariadbSupportsSandboxFlag(inst.Version),
	}
	res, err := m.Loader.Load(ctx, req)
	if err != nil && ctx.Err() == nil && sandbox.ReasonOf(err) == "" {
		var ee *sandbox.ExitError
		if !errors.As(err, &ee) {
			ee = sandbox.NewExitError(sandbox.ExitRuntime, "", err)
			err = ee
		}
		ee.Reason = sandbox.ReasonLoadFailed
	}
	return res.SanitizeStats.Warnings, err
}

func loadingText(dump string) string {
	if dump == "-" {
		return "Loading the dump from standard input"
	}
	text := "Loading " + filepath.Base(dump)
	if fi, err := os.Stat(dump); err == nil && fi.Mode().IsRegular() {
		text += " (" + FormatSize(fi.Size()) + ")"
	}
	return text
}

// A dump counts as half loaded from the start: dbbox can be killed at any time.
func initialLoadState(opts UpOptions) sandbox.LoadState {
	if opts.FromDump != "" {
		return sandbox.LoadStateLoading
	}
	return ""
}

func initialProvenance(opts UpOptions) sandbox.Provenance {
	if opts.FromDump != "" {
		return sandbox.ProvenanceUnverifiedLocal
	}
	return sandbox.ProvenanceEmpty
}

// creationFailed shows the end of the server log and then, unless the user wants to
// keep it, removes a new instance that did not start or whose dump did not load.
func (m *Manager) creationFailed(ctx context.Context, inst sandbox.Instance, opts UpOptions, err error) error {
	if ctx.Err() == nil {
		logtail.Print(m.Options.Progress, m.Layout.ErrorLogPath(inst.ID))
	}
	if opts.KeepOnError {
		return err
	}
	m.rollbackNewInstance(inst)
	return m.explainDeleted(ctx, inst.ID, "run again with --keep-on-error to keep the sandbox and its logs", err)
}

// explainDeleted adds a hint to the error of an instance that is deleted, and drops
// the name of its load log.
func (m *Manager) explainDeleted(ctx context.Context, id, hint string, err error) error {
	if ctx.Err() != nil {
		return err
	}
	out := addHint(err, hint)
	out.Msg = strings.Replace(out.Msg, fmt.Sprintf(" (full log: %s)", m.Layout.LoadLogPath(id)), "", 1)
	return out
}

// addHint returns err with one more hint.
func addHint(err error, hint string) *sandbox.ExitError {
	out := sandbox.ExitError{Code: sandbox.ExitRuntime, Err: err}
	if ee, ok := err.(*sandbox.ExitError); ok {
		out = *ee
	}
	if out.Hint != "" {
		out.Hint += "; "
	}
	out.Hint += hint
	return &out
}

// rollbackNewInstance stops and removes an instance whose creation failed.
func (m *Manager) rollbackNewInstance(inst sandbox.Instance) {
	cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ilock, err := flock.Acquire(cleanCtx, m.Layout.InstanceLockPath(inst.ID))
	if err == nil {
		_ = ilock.WriteHolderInfo(os.Getpid())
		_ = m.Supervisor.Stop(cleanCtx, inst, supervisor.StopOpts{Discard: true})
		err = m.removeInstance(cleanCtx, inst.ID, ilock)
	}
	if err != nil {
		m.warn(fmt.Sprintf("the unfinished sandbox %q was not removed, do it with 'rm --force': %v", inst.Name, err))
	}
}

// finishLoad records that the dump is completely loaded, and what it holds.
func (m *Manager) finishLoad(ctx context.Context, id string, prov sandbox.Provenance, dst *sandbox.Instance) error {
	ilock, err := flock.Acquire(ctx, m.Layout.InstanceLockPath(id))
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "acquire sandbox lock after the load", err)
	}
	defer func() { _ = ilock.Release() }()
	_ = ilock.WriteHolderInfo(os.Getpid())

	inst, err := sandbox.ReadInstance(m.Layout.InstanceJSONPath(id))
	if err != nil {
		name := id
		if dst != nil {
			name = dst.Name
		}
		return m.explainGone(id, name, err)
	}
	inst.Provenance = prov
	inst.LoadState = ""
	inst.UpdatedAt = m.now()
	if err := sandbox.WriteInstance(m.Layout.InstanceJSONPath(id), inst); err != nil {
		return err
	}
	if dst != nil {
		*dst = inst
	}
	return nil
}

// Down stops one named (or CWD-inferred) sandbox or all registered sandboxes,
// optionally removing instance state when opts.Remove is true.
func (m *Manager) Down(ctx context.Context, opts DownOptions) (DownResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.All && strings.TrimSpace(opts.Name) != "" {
		return DownResult{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"--all cannot be combined with an explicit sandbox name",
			"either pass --all or specify a single sandbox name",
			nil,
		)
	}

	if opts.All {
		reg, err := m.readNamesTier1(ctx)
		if err != nil {
			return DownResult{}, err
		}
		names := make([]string, 0, len(reg.Names))
		for n := range reg.Names {
			names = append(names, n)
		}
		sort.Strings(names)

		var res DownResult
		for _, n := range names {
			var stopped, removed bool
			inst, exists, err := m.lookupNamedInstance(ctx, n, false)
			if err == nil && exists {
				stopped, removed, err = m.downInstance(ctx, inst, opts)
			}
			if stopped {
				res.Stopped = append(res.Stopped, n)
			}
			if removed {
				res.Removed = append(res.Removed, n)
			}
			if err != nil {
				res.Failed = append(res.Failed, DownFailure{Name: n, Err: err})
				if ctx.Err() != nil {
					break
				}
			}
		}
		if len(res.Failed) > 0 {
			return res, res.Failed[0].Err
		}
		return res, nil
	}

	projectDir := resolveProjectDir(opts.ProjectDir)
	name, nameInferred, err := resolveInstanceName(opts.Name, projectDir)
	if err != nil {
		return DownResult{}, err
	}

	inst, exists, err := m.lookupNamedInstance(ctx, name, false)
	if err != nil {
		return DownResult{}, err
	}
	if !exists {
		return DownResult{}, unknownSandbox(name, nil)
	}
	if nameInferred {
		if err := sandbox.CheckProjectDirCollision(inst, projectDir); err != nil {
			return DownResult{}, err
		}
	}

	stopped, removed, err := m.downInstance(ctx, inst, opts)
	if err != nil {
		return DownResult{}, err
	}
	var res DownResult
	if stopped {
		res.Stopped = append(res.Stopped, inst.Name)
	}
	if removed {
		res.Removed = append(res.Removed, inst.Name)
	}
	return res, nil
}

func (m *Manager) downInstance(ctx context.Context, inst sandbox.Instance, opts DownOptions) (stopped bool, removed bool, err error) {
	instDir := m.Layout.InstanceDir(inst.ID)
	ilock, refreshed, err := m.waitForInstanceLock(ctx, inst)
	if err != nil {
		return false, false, err
	}
	inst = refreshed

	lockReleased := false
	defer func() {
		if !lockReleased {
			_ = ilock.Release()
		}
	}()

	if err := m.reconcileIntent(instDir); err != nil {
		return false, false, err
	}

	inst, err = sandbox.ReadInstance(m.Layout.InstanceJSONPath(inst.ID))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, false, unknownSandbox(inst.Name, err)
		}
		return false, false, err
	}

	rt, err := m.Supervisor.Status(ctx, inst)
	if err != nil {
		return false, false, err
	}
	priorPort := rt.Port
	if priorPort == 0 {
		priorPort = inst.LastPort
	}

	if rt.State == sandbox.StateRunning {
		if err := m.Supervisor.Stop(ctx, inst, supervisor.StopOpts{
			Fast:    !opts.SlowShutdown,
			Force:   opts.Force,
			Delete:  opts.Remove,
			Timeout: opts.Timeout,
		}); err != nil {
			return false, false, err
		}
		stopped = true
	}

	lockReleased = true
	if opts.Remove {
		if err := m.removeInstance(ctx, inst.ID, ilock); err != nil {
			return stopped, false, err
		}
		return stopped, true, nil
	}
	if err := ilock.Release(); err != nil {
		return stopped, false, sandbox.NewExitError(sandbox.ExitRuntime, "release sandbox lock", err)
	}

	// Strictly AFTER releasing Tier 2 instance.lock: free port under Tier 1
	// global.lock.
	if priorPort > 0 {
		_ = m.Supervisor.ReleasePort(ctx, priorPort, inst.ID)
	}
	return stopped, false, nil
}

// ResolveInstanceID resolves a registered sandbox name to its validated 8-char
// instance ID via a brief Tier 1 read of names.json without acquiring Tier 2
// instance.lock or reading snapshot metadata (safe for log tailing while
// lifecycle commands hold instance.lock).
func (m *Manager) ResolveInstanceID(ctx context.Context, name string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandbox.ValidateName(name); err != nil {
		return "", err
	}
	reg, err := m.readNamesTier1(ctx)
	if err != nil {
		return "", err
	}
	id, ok := reg.Names[name]
	if !ok || !isValidInstanceID(id) {
		return "", unknownSandbox(name, nil)
	}
	if _, err := os.Stat(m.Layout.InstanceJSONPath(id)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", unknownSandbox(name, nil)
		}
		return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("inspect sandbox %q metadata", name), err)
	}
	return id, nil
}

// List returns live-reconciled summaries of all registered sandboxes without
// exposing any credentials.
func (m *Manager) List(ctx context.Context) ([]InstanceSummary, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	reg, err := m.readNamesTier1(ctx)
	if err != nil {
		return nil, err
	}

	names := make([]string, 0, len(reg.Names))
	for n := range reg.Names {
		names = append(names, n)
	}
	sort.Strings(names)

	out := make([]InstanceSummary, 0, len(names))
	for _, n := range names {
		id := reg.Names[n]
		if !isValidInstanceID(id) {
			continue
		}
		inst, err := loadInstance(m.Layout, id, n)
		if errors.Is(err, errInstanceRemovedConcurrently) {
			continue
		}
		summary := InstanceSummary{Instance: inst}
		problem := ""
		if err != nil {
			summary.Instance = sandbox.Instance{ID: id, Name: n}
			problem = err.Error()
		}
		summary.RuntimeState, err = m.Supervisor.Status(ctx, summary.Instance)
		if err != nil {
			summary.RuntimeState.State = sandbox.StateStopped
			if procinfo.ProbeDataDir(m.Layout.DataDir(id)) != nil {
				summary.RuntimeState.State = sandbox.StateRunning
			}
			problem = firstNonEmpty(problem, damagedInstance(n, err).Error())
		}
		summary.Sandbox, _ = m.view(summary.Instance, summary.RuntimeState)
		summary.Problem = problem
		if m.Snapshotter != nil {
			snaps, err := m.Snapshotter.List(m.Layout.InstanceDir(id))
			if err != nil {
				summary.Problem = firstNonEmpty(summary.Problem, err.Error())
			}
			summary.SnapshotCount = len(snaps)
		}
		out = append(out, summary)
	}
	return out, nil
}

// Inspect reconciles restore intent and live state for a named sandbox and
// returns full redacted details plus its committed snapshots.
func (m *Manager) Inspect(ctx context.Context, name string) (InstanceDetail, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandbox.ValidateName(name); err != nil {
		return InstanceDetail{}, err
	}

	inst, exists, err := m.findSandbox(ctx, name)
	if err != nil {
		return InstanceDetail{}, err
	}
	if !exists {
		return InstanceDetail{}, unknownSandbox(name, nil)
	}

	instDir := m.Layout.InstanceDir(inst.ID)
	ilock, refreshed, err := acquireExistingInstanceLock(ctx, m.Layout, inst.ID, inst.Name)
	if err != nil {
		return InstanceDetail{}, err
	}
	inst = refreshed
	if rerr := m.reconcileIntent(instDir); rerr != nil {
		_ = ilock.Release()
		return InstanceDetail{}, rerr
	}
	inst, err = sandbox.ReadInstance(m.Layout.InstanceJSONPath(inst.ID))
	_ = ilock.Release()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return InstanceDetail{}, unknownSandbox(name, err)
		}
		return InstanceDetail{}, err
	}

	rt, err := m.Supervisor.Status(ctx, inst)
	if err != nil {
		return InstanceDetail{}, err
	}

	var snaps []sandbox.SnapshotMeta
	if m.Snapshotter != nil {
		snaps, err = m.Snapshotter.List(instDir)
		if err != nil {
			return InstanceDetail{}, err
		}
	}

	detail := InstanceDetail{Instance: inst, RuntimeState: rt, Snapshots: snaps}
	detail.Sandbox, _ = m.view(inst, rt)
	detail.SnapshotCount = len(snaps)
	return detail, nil
}

// DSN formats a connection string for name and role via engine.Driver.FormatDSN,
// redacting passwords by default unless opts.WithPassword is true. With the password
// of a role that can write the provenance becomes "modified", see MarkModified.
func (m *Manager) DSN(ctx context.Context, opts DSNOptions) (DSNResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandbox.ValidateName(opts.Name); err != nil {
		return DSNResult{}, err
	}
	role := opts.Role
	if role == "" {
		role = sandbox.RoleRW
	}
	if err := validateRole(role); err != nil {
		return DSNResult{}, err
	}
	format := strings.ToLower(strings.TrimSpace(opts.Format))
	if format == "" {
		format = "uri"
	}

	inst, exists, err := m.findSandbox(ctx, opts.Name)
	if err != nil {
		return DSNResult{}, err
	}
	if !exists {
		return DSNResult{}, unknownSandbox(opts.Name, nil)
	}

	rt, err := m.Supervisor.Status(ctx, inst)
	if err != nil {
		return DSNResult{}, err
	}
	if rt.State != sandbox.StateRunning {
		return DSNResult{}, notRunning(inst.Name, rt.State)
	}

	credsPath := m.Layout.CredentialsPath(inst.ID)
	creds, err := sandbox.ReadCredentials(credsPath)
	if err != nil {
		return DSNResult{}, err
	}
	driver, err := m.driverFor(inst.Engine)
	if err != nil {
		return DSNResult{}, err
	}

	host := firstNonEmpty(rt.Host, "127.0.0.1")
	formatted, err := driver.FormatDSN(inst, host, rt.Port, creds, role, format, opts.WithPassword)
	if err != nil {
		return DSNResult{}, err
	}

	// Look before taking the lock: a snapshot command can hold it for minutes.
	if opts.WithPassword && !alreadyModified(inst.Provenance) {
		if err := m.markModifiedByID(ctx, inst.ID, inst.Name, role, false); err != nil {
			return DSNResult{}, err
		}
	}

	hint := ""
	if !opts.WithPassword {
		hint = fmt.Sprintf("Password file: %s (owner-only); pass --with-password or use 'exec'", credsPath)
	}
	return DSNResult{
		Formatted:       formatted,
		Role:            role,
		Format:          format,
		Redacted:        !opts.WithPassword,
		CredentialsFile: credsPath,
		Hint:            hint,
	}, nil
}

// MarkModified sets the provenance to "modified" when a role that can write (rw
// or admin) operates on the sandbox: "empty" or the text of a LoadGate would no
// longer be true. RoleRO keeps the provenance.
func (m *Manager) MarkModified(ctx context.Context, name string, role sandbox.Role) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateRole(role); err != nil {
		return err
	}
	if role == sandbox.RoleRO {
		return nil
	}
	if err := sandbox.ValidateName(name); err != nil {
		return err
	}

	inst, exists, err := m.lookupNamedInstance(ctx, name, false)
	if err != nil {
		return err
	}
	if !exists {
		return unknownSandbox(name, nil)
	}

	return m.markModifiedByID(ctx, inst.ID, inst.Name, role, false)
}

func (m *Manager) markModifiedByID(ctx context.Context, instID, name string, role sandbox.Role, requireRunning bool) error {
	if err := validateRole(role); err != nil {
		return err
	}
	if role == sandbox.RoleRO && !requireRunning {
		return nil
	}

	ilock, current, err := acquireExistingInstanceLock(ctx, m.Layout, instID, name)
	if err != nil {
		return err
	}
	defer func() { _ = ilock.Release() }()

	if requireRunning {
		rt, serr := m.Supervisor.Status(ctx, current)
		if serr != nil {
			return serr
		}
		if rt.State != sandbox.StateRunning {
			return notRunning(current.Name, rt.State)
		}
	}

	if role == sandbox.RoleRO {
		return nil
	}
	if alreadyModified(current.Provenance) {
		return nil
	}
	current.Provenance = sandbox.ProvenanceModified
	current.UpdatedAt = m.now()
	return sandbox.WriteInstance(m.Layout.InstanceJSONPath(instID), current)
}

// alreadyModified reports whether p stays as it is when somebody can write.
func alreadyModified(p sandbox.Provenance) bool {
	return p == sandbox.ProvenanceUnverifiedLocal || p == sandbox.ProvenanceModified
}

// BuildExecEnv returns child environment KEY=VALUE entries for connecting to a
// running sandbox, for MergeChildEnv.
// Write-capable roles (rw, admin) downgrade clean provenance to modified via
// markModifiedByID on the exact resolved instance ID.
func (m *Manager) BuildExecEnv(ctx context.Context, name string, role sandbox.Role) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandbox.ValidateName(name); err != nil {
		return nil, err
	}
	if role == "" {
		role = sandbox.RoleRW
	}
	if err := validateRole(role); err != nil {
		return nil, err
	}

	inst, exists, err := m.findSandbox(ctx, name)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, unknownSandbox(name, nil)
	}

	rt, err := m.Supervisor.Status(ctx, inst)
	if err != nil {
		return nil, err
	}
	if rt.State != sandbox.StateRunning {
		return nil, notRunning(inst.Name, rt.State)
	}

	creds, err := sandbox.ReadCredentials(m.Layout.CredentialsPath(inst.ID))
	if err != nil {
		return nil, err
	}

	env, err := m.buildExecEnvForState(inst, rt, creds, role)
	if err != nil {
		return nil, err
	}

	if err := m.markModifiedByID(ctx, inst.ID, inst.Name, role, true); err != nil {
		return nil, err
	}
	return env, nil
}

func (m *Manager) buildExecEnvForState(
	inst sandbox.Instance,
	rt sandbox.RuntimeState,
	creds sandbox.Credentials,
	role sandbox.Role,
) ([]string, error) {
	if err := validateRole(role); err != nil {
		return nil, err
	}
	driver, err := m.driverFor(inst.Engine)
	if err != nil {
		return nil, err
	}

	host := firstNonEmpty(rt.Host, "127.0.0.1")
	uriDSN, err := driver.FormatDSN(inst, host, rt.Port, creds, role, "uri", true)
	if err != nil {
		return nil, err
	}

	user, pass, dbName := roleCredentials(inst, creds, role)

	env := []string{
		"DATABASE_URL=" + uriDSN,
		"DBBOX_DSN=" + uriDSN,
		"DBBOX_PASSWORD=" + pass,

		"MYSQL_HOST=" + host,
		"MYSQL_TCP_PORT=" + strconv.Itoa(rt.Port),
		"MYSQL_USER=" + user,
		"MYSQL_PWD=" + pass,
	}
	if dbName != "" {
		env = append(env, "MYSQL_DB="+dbName)
	}
	return env, nil
}

// MergeChildEnv merges overrides onto baseEnv, replacing any matching keys
// (case-insensitively on Windows). MYSQL_* and MARIADB_* of baseEnv are left
// out: they belong to another database than the sandbox.
func MergeChildEnv(baseEnv, overrides []string) []string {
	overrideKeys := make(map[string]struct{}, len(overrides))
	for _, entry := range overrides {
		k := envEntryKey(entry)
		if runtime.GOOS == "windows" {
			k = strings.ToUpper(k)
		}
		overrideKeys[k] = struct{}{}
	}
	out := make([]string, 0, len(baseEnv)+len(overrides))
	for _, entry := range scrubDBClientEnv(baseEnv) {
		k := envEntryKey(entry)
		if runtime.GOOS == "windows" {
			k = strings.ToUpper(k)
		}
		if _, replaced := overrideKeys[k]; replaced {
			continue
		}
		out = append(out, entry)
	}
	out = append(out, overrides...)
	return out
}

// SQLClientCommand prepares a hardened bundled mysql/mariadb client invocation
// with a temporary owner-only --defaults-file (strictly argv[1]) and scrubbed
// environment. Write-capable roles (rw, admin) record MarkModified.
func (m *Manager) SQLClientCommand(ctx context.Context, name string, role sandbox.Role) (SQLClientSpec, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandbox.ValidateName(name); err != nil {
		return SQLClientSpec{}, err
	}
	if role == "" {
		role = sandbox.RoleRW
	}
	if err := validateRole(role); err != nil {
		return SQLClientSpec{}, err
	}

	inst, exists, err := m.lookupNamedInstance(ctx, name, false)
	if err != nil {
		return SQLClientSpec{}, err
	}
	if !exists {
		return SQLClientSpec{}, unknownSandbox(name, nil)
	}

	rt, err := m.Supervisor.Status(ctx, inst)
	if err != nil {
		return SQLClientSpec{}, err
	}
	if rt.State != sandbox.StateRunning {
		return SQLClientSpec{}, notRunning(inst.Name, rt.State)
	}

	driver, err := m.driverFor(inst.Engine)
	if err != nil {
		return SQLClientSpec{}, err
	}

	clientBin, err := m.resolveClientBinary(ctx, inst, driver)
	if err != nil {
		return SQLClientSpec{}, err
	}
	if em, ok := m.EngineManager.(*engine.Manager); ok {
		if err := em.EnsureClientStarts(ctx, clientBin); err != nil {
			return SQLClientSpec{}, err
		}
	}

	creds, err := sandbox.ReadCredentials(m.Layout.CredentialsPath(inst.ID))
	if err != nil {
		return SQLClientSpec{}, err
	}

	user, pass, dbName := roleCredentials(inst, creds, role)
	host := firstNonEmpty(rt.Host, "127.0.0.1")
	socket := sandbox.ExistingSocket(rt.Socket)

	if socket == "" {
		if host != "127.0.0.1" {
			return SQLClientSpec{}, sandbox.NewExitError(
				sandbox.ExitRefusal,
				fmt.Sprintf("SQL client refuses non-loopback host %q (only 127.0.0.1 is allowed)", host),
				nil,
			)
		}
		if rt.Port < 1 || rt.Port > 65535 {
			return SQLClientSpec{}, sandbox.NewExitError(
				sandbox.ExitUsage,
				fmt.Sprintf("invalid TCP port %d for SQL client (must be 1..65535)", rt.Port),
				nil,
			)
		}
	}
	if containsControlOrNewline(user) || containsControlOrNewline(pass) ||
		containsControlOrNewline(host) || containsControlOrNewline(rt.Socket) {
		return SQLClientSpec{}, sandbox.NewExitError(
			sandbox.ExitRefusal,
			"invalid control character in SQL client connection parameter",
			nil,
		)
	}

	cnfPath, err := writeSQLDefaultsFile(m.Layout.TmpDir(inst.ID), user, pass, host, rt.Port, socket)
	if err != nil {
		return SQLClientSpec{}, err
	}
	cleanup := func() { _ = sandbox.RemoveWithRetry(cnfPath) }
	cnfArg := cnfPath
	if inst.Engine == "mysql" {
		if cnfArg, err = sandbox.PlainPath(cnfPath); err != nil {
			cleanup()
			return SQLClientSpec{}, err
		}
	}

	if err := m.markModifiedByID(ctx, inst.ID, inst.Name, role, true); err != nil {
		cleanup()
		return SQLClientSpec{}, err
	}

	args := []string{
		"--defaults-file=" + cnfArg, // Strictly argv[1]
		"--local-infile=0",
		"--default-character-set=utf8mb4",
		"--user=" + user,
	}
	if socket != "" {
		args = append(args, "--socket="+socket)
	} else {
		args = append(args,
			"--protocol=TCP",
			"--host="+host,
			"--port="+strconv.Itoa(rt.Port),
		)
		if inst.Engine == "mysql" {
			args = append(args, "--ssl-mode=REQUIRED")
		}
	}
	if dbName != "" {
		args = append(args, "--database="+dbName)
	}

	env := scrubDBClientEnv(os.Environ())
	env = append(env, "MYSQL_TEST_LOGIN_FILE="+filepath.Join(m.Layout.TmpDir(inst.ID), "no-login.cnf"))
	env = append(env, sandbox.LibraryPathEnv(clientBin)...)

	return SQLClientSpec{
		Binary:       clientBin,
		Args:         args,
		Env:          env,
		DefaultsFile: cnfPath,
		Cleanup:      cleanup,
	}, nil
}

// ValidateExtraSQLClientArgs validates caller-supplied extra arguments for
// `dbbox sql ... -- <extra>` and refuses connection or security-override flags
// (returning ExitRefusal = 3).
func ValidateExtraSQLClientArgs(extra []string) error {
	skipNext := false
	for _, arg := range extra {
		if strings.IndexByte(arg, 0) >= 0 {
			return sandbox.NewExitError(sandbox.ExitRefusal, "refusing NUL byte in SQL client argument", nil)
		}
		if skipNext {
			skipNext = false
			continue
		}
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}

		// Long flags (--flag or --flag=value).
		if strings.HasPrefix(arg, "--") {
			rawOpt := arg[2:]
			hasEq := false
			optName := rawOpt
			if idx := strings.IndexByte(rawOpt, '='); idx >= 0 {
				optName = rawOpt[:idx]
				hasEq = true
			}
			unprefixed := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(optName), "_", "-"))
			norm := normalizeMySQLClientLongOpt(optName)
			if isBlockedSQLClientLongOpt(norm) {
				return sandbox.NewExitErrorWithHint(
					sandbox.ExitRefusal,
					fmt.Sprintf("refusing extra SQL client flag %q: overriding connection or security options is not allowed", arg),
					"use --role instead of passing connection, credential, defaults-file, or local-infile flags",
					nil,
				)
			}
			// Value-taking benign long flags that may be followed by SQL text
			// starting with '-' (e.g. --execute "-- comment"). Only match exact
			// unprefixed names so --skip-*/--disable-*/--loose-* negations cannot
			// skip validation of the following argument.
			if !hasEq && (unprefixed == "execute" || unprefixed == "database" || unprefixed == "delimiter" || unprefixed == "prompt" || unprefixed == "tee") {
				skipNext = true
			}
			continue
		}

		// Short flags (-h, -P3306, -ufoo, -W, grouped -vP3306, etc.).
		cluster := arg[1:]
		for i := 0; i < len(cluster); i++ {
			ch := cluster[i]
			switch ch {
			case 'h', 'P', 'S', 'u', 'p', 'W':
				return sandbox.NewExitErrorWithHint(
					sandbox.ExitRefusal,
					fmt.Sprintf("refusing extra SQL client flag %q (-%c): overriding connection or credential options is not allowed", arg, ch),
					"use --role instead of passing -h, -P, -S, -u, -p, or -W",
					nil,
				)
			case 'e', 'D':
				// -e (--execute) and -D (--database) consume the remainder of the
				// token as their value, or the next argv entry if at end of cluster.
				if i == len(cluster)-1 {
					skipNext = true
				}
				i = len(cluster)
			}
		}
	}
	return nil
}

func normalizeMySQLClientLongOpt(name string) string {
	s := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), "_", "-"))
	for {
		switch {
		case strings.HasPrefix(s, "loose-"):
			s = strings.TrimPrefix(s, "loose-")
		case strings.HasPrefix(s, "skip-"):
			s = strings.TrimPrefix(s, "skip-")
		case strings.HasPrefix(s, "disable-"):
			s = strings.TrimPrefix(s, "disable-")
		case strings.HasPrefix(s, "enable-"):
			s = strings.TrimPrefix(s, "enable-")
		default:
			return s
		}
	}
}

var blockedSQLClientLongOpts = []string{
	"host",
	"port",
	"socket",
	"protocol",
	"pipe",
	"user",
	"password",
	"local-infile",
	"defaults-file",
	"defaults-extra-file",
	"defaults-group-suffix",
	"no-defaults",
	"login-path",
	"ssl",
	"ssl-mode",
}

func isBlockedSQLClientLongOpt(norm string) bool {
	if norm == "" {
		return false
	}
	if strings.HasPrefix(norm, "ssl-") || strings.HasPrefix(norm, "defaults-") || strings.HasPrefix(norm, "tls-") {
		return true
	}
	for _, b := range blockedSQLClientLongOpts {
		if norm == b || (len(norm) >= 2 && strings.HasPrefix(b, norm)) {
			return true
		}
	}
	return false
}

// RunEphemeral runs Pass 1 InspectGate and engine/template setup before
// creating an ephemeral instance directory, boots the daemon with OS
// containment via Supervisor.RunEphemeral, loads any --from dump, invokes
// onReady with the live UpResult and child environment, and unconditionally
// deletes the ephemeral instance directory on return. While onReady works, DSN,
// BuildExecEnv and Inspect of this Manager find the sandbox by its name.
func (m *Manager) RunEphemeral(ctx context.Context, opts RunOptions, onReady func(res UpResult, env []string) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := supervisor.RefuseInChild(); err != nil {
		return err
	}

	upOpts := opts.UpOptions
	upOpts.Ephemeral = true

	role := opts.Role
	if role == "" {
		role = sandbox.RoleRW
	}
	if err := validateRole(role); err != nil {
		return err
	}

	fsCaseSensitive, resolvedLCTN, err := m.validateUpOptions(upOpts)
	if err != nil {
		return err
	}
	if err := m.checkMinFreeRAM(upOpts.MinFreeRAMMB); err != nil {
		return err
	}

	// Pass 1 InspectGate + engine/template resolution BEFORE creating <inst>.
	prep, err := m.prepareFreshArtifacts(ctx, upOpts, fsCaseSensitive, resolvedLCTN)
	if err != nil {
		return err
	}

	ownerID, err := sandbox.GenerateSecretHex()
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitStateIO, "generate owner ID", err)
	}
	creds, err := sandbox.GenerateCredentials()
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitStateIO, "generate sandbox credentials", err)
	}

	id, ilock, err := m.lockNewInstanceID()
	if err != nil {
		return err
	}
	name := upOpts.Name
	if name == "" {
		name = "eph-" + id
	}

	// Unconditionally delete ephemeral <inst> dir on return.
	defer func() {
		_ = ilock.Release()
		m.removeEphemeral(id)
	}()
	instDir := m.Layout.InstanceDir(id)
	if err := sandbox.EnsureOwnerOnlyDir(instDir); err != nil {
		return sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("create ephemeral sandbox directory %q", instDir), err)
	}

	now := m.now()
	inst := sandbox.Instance{
		SchemaVersion: sandbox.StateSchemaVersion,
		ID:            id,
		Name:          name,
		ProjectDir:    resolveProjectDir(upOpts.ProjectDir),
		Engine:        prep.resolved.Spec.Family,
		Version:       prep.version,
		EngineDir:     prep.engineDir,
		Database:      prep.database,
		LCTN:          prep.lctn,
		RAM:           prep.ram,
		CPUs:          upOpts.CPUs,
		MinFreeRAMMB:  upOpts.MinFreeRAMMB,
		SQLMode:       upOpts.SQLMode,
		Timezone:      prep.timezone,
		PinnedPort:    upOpts.Port,
		BootTimeout:   prep.bootTO,
		Ephemeral:     true,
		Provenance:    initialProvenance(upOpts),
		LoadState:     initialLoadState(upOpts),
		OwnerID:       ownerID,
		Bootstrapped:  false,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	cloneStats, err := m.populateInstanceDir(ctx, inst, creds, prep.tplDataDir)
	if err != nil {
		return err
	}

	// The supervisor, on macOS another process, locks the instance again until
	// runtime.json is written. It takes the global lock for the port first, so this
	// lock can't be handed over. Meanwhile prune leaves the instance alone because
	// it is young and has no runtime.json.
	if err := ilock.Release(); err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "release sandbox lock before boot", err)
	}

	failed := func(err error) error {
		if ctx.Err() == nil {
			logtail.Print(m.Options.Progress, m.Layout.ErrorLogPath(id))
		}
		return m.explainDeleted(ctx, id, "to keep the sandbox and its logs, repeat it with 'up --keep-on-error'", err)
	}
	started := false
	bootStart := m.now()
	err = m.runFirst(ctx, inst, prep, func(rt sandbox.RuntimeState) error {
		started = true
		bootMS := nonNegativeMS(m.now().Sub(bootStart))
		if refreshed, rerr := sandbox.ReadInstance(m.Layout.InstanceJSONPath(inst.ID)); rerr == nil {
			inst = refreshed
		}

		var loadMS int64
		var loadWarnings []string
		if upOpts.FromDump != "" {
			loadStart := m.now()
			var err error
			if loadWarnings, err = m.loadDumpIntoInstance(ctx, inst, rt, creds, prep, upOpts); err != nil {
				return failed(err)
			}
			loadMS = nonNegativeMS(m.now().Sub(loadStart))

			prov := prep.gateResult.Provenance
			if prov == "" {
				prov = sandbox.ProvenanceUnverifiedLocal
			}
			if err := m.finishLoad(ctx, inst.ID, prov, &inst); err != nil {
				return err
			}
		}

		res, err := m.buildUpResult(inst, rt, bootMS, loadMS, UpCreated, cloneStats.Backend, loadWarnings)
		if err != nil {
			return err
		}
		env, err := m.buildExecEnvForState(inst, rt, creds, role)
		if err != nil {
			return err
		}
		if onReady == nil {
			return nil
		}
		if err := m.markModifiedByID(ctx, id, name, role, false); err != nil {
			return err
		}
		m.running.Store(name, id)
		defer m.running.Delete(name)
		return onReady(res, env)
	})
	if err != nil && !started {
		return failed(err)
	}
	return err
}

// SnapSave creates a quiesced CoW snapshot for instanceName.
func (m *Manager) SnapSave(ctx context.Context, instanceName string, opts snapshot.SaveOptions) (snapshot.SaveResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandbox.ValidateName(instanceName); err != nil {
		return snapshot.SaveResult{}, err
	}
	if err := sandbox.ValidateSnapshotName(opts.Name); err != nil {
		return snapshot.SaveResult{}, err
	}
	inst, exists, err := m.lookupNamedInstance(ctx, instanceName, false)
	if err != nil {
		return snapshot.SaveResult{}, err
	}
	if !exists {
		return snapshot.SaveResult{}, unknownSandbox(instanceName, nil)
	}
	return m.Snapshotter.Save(ctx, inst, opts)
}

// SnapRestore restores a verified CoW snapshot into instanceName.
func (m *Manager) SnapRestore(ctx context.Context, instanceName string, opts snapshot.RestoreOptions) (snapshot.RestoreResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandbox.ValidateName(instanceName); err != nil {
		return snapshot.RestoreResult{}, err
	}
	if err := sandbox.ValidateSnapshotName(opts.Name); err != nil {
		return snapshot.RestoreResult{}, err
	}
	inst, exists, err := m.lookupNamedInstance(ctx, instanceName, false)
	if err != nil {
		return snapshot.RestoreResult{}, err
	}
	if !exists {
		return snapshot.RestoreResult{}, unknownSandbox(instanceName, nil)
	}
	return m.Snapshotter.Restore(ctx, inst, opts)
}

// SnapList lists committed snapshots for instanceName.
func (m *Manager) SnapList(ctx context.Context, instanceName string) ([]sandbox.SnapshotMeta, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandbox.ValidateName(instanceName); err != nil {
		return nil, err
	}
	inst, exists, err := m.lookupNamedInstance(ctx, instanceName, false)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, unknownSandbox(instanceName, nil)
	}
	return m.Snapshotter.List(m.Layout.InstanceDir(inst.ID))
}

// SnapRemove removes a named snapshot from instanceName.
func (m *Manager) SnapRemove(ctx context.Context, instanceName, snapName string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandbox.ValidateName(instanceName); err != nil {
		return err
	}
	if err := sandbox.ValidateSnapshotName(snapName); err != nil {
		return err
	}
	inst, exists, err := m.lookupNamedInstance(ctx, instanceName, false)
	if err != nil {
		return err
	}
	if !exists {
		return unknownSandbox(instanceName, nil)
	}
	return m.Snapshotter.Remove(ctx, inst, snapName)
}

// Remove deletes a named sandbox instance and all of its snapshots. Running
// instances are refused unless force is true (in which case the daemon is
// stopped first under Tier 2 instance.lock). Force also removes an instance
// whose state files are missing or damaged.
func (m *Manager) Remove(ctx context.Context, name string, force bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandbox.ValidateName(name); err != nil {
		return err
	}
	reg, err := m.readNamesTier1(ctx)
	if err != nil {
		return err
	}
	id, ok := reg.Names[name]
	if !ok || !isValidInstanceID(id) {
		return unknownSandbox(name, nil)
	}

	ilock, err := flock.Acquire(ctx, m.Layout.InstanceLockPath(id))
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("acquire sandbox lock for %q", name), err)
	}
	_ = ilock.WriteHolderInfo(os.Getpid())

	inst, err := loadInstance(m.Layout, id, name)
	if err != nil {
		if !force || errors.Is(err, sandbox.ErrNewerState) || errors.Is(err, sandbox.ErrWrongInstance) {
			_ = ilock.Release()
			return err
		}
		inst = sandbox.Instance{ID: id, Name: name}
	}

	rt, err := m.Supervisor.Status(ctx, inst)
	if err != nil && (!force || errors.Is(err, sandbox.ErrNewerState)) {
		_ = ilock.Release()
		return damagedInstance(name, err)
	}
	if err == nil && rt.State == sandbox.StateRunning {
		if !force {
			_ = ilock.Release()
			return sandbox.NewExitErrorWithHint(
				sandbox.ExitRuntime,
				fmt.Sprintf("cannot remove running sandbox %q", name),
				"stop it with 'down' first or pass --force",
				nil,
			).Because(sandbox.ReasonRunning)
		}
		if err := m.Supervisor.Stop(ctx, inst, supervisor.StopOpts{Fast: true, Force: true, Delete: true}); err != nil {
			_ = ilock.Release()
			return err
		}
	}
	return m.removeInstance(ctx, id, ilock)
}

// removeInstance deletes an instance whose lock the caller holds and whose
// server is stopped. It releases the lock.
func (m *Manager) removeInstance(ctx context.Context, id string, ilock *flock.FileLock) error {
	warning, err := supervisor.RemoveInstance(ctx, m.Layout, id, ilock)
	if warning != "" {
		m.warn(warning)
	}
	return err
}

// removeEphemeral deletes what the supervisor has left of an ephemeral instance.
func (m *Manager) removeEphemeral(id string) {
	if !fileExists(m.Layout.InstanceDir(id)) {
		return
	}
	ctx := context.Background()
	ilock, err := flock.Acquire(ctx, m.Layout.InstanceLockPath(id))
	if err == nil {
		_ = ilock.WriteHolderInfo(os.Getpid())
		err = m.removeInstance(ctx, id, ilock)
	}
	if err != nil {
		m.warn(fmt.Sprintf("the ephemeral sandbox was not removed, 'prune' does it later: %v", err))
	}
}

func (m *Manager) warn(msg string) {
	if m.Warn != nil {
		m.Warn(msg)
	}
}

// EngineInstall downloads, verifies, and caches an engine binary matching specStr.
func (m *Manager) EngineInstall(ctx context.Context, specStr string) (engine.ResolvedEngine, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	spec, err := sandbox.ValidateEngineSpec(specStr)
	if err != nil {
		return engine.ResolvedEngine{}, err
	}
	return m.EngineManager.Install(ctx, spec)
}

// EngineList returns all cached engine binaries under the engine cache directory.
func (m *Manager) EngineList() ([]engine.InstalledEngine, error) {
	return m.EngineManager.ListInstalled()
}

// EngineAvailable returns a copy of the available engine manifest.
func (m *Manager) EngineAvailable() (*engine.Manifest, error) {
	if concrete, ok := m.EngineManager.(*engine.Manager); ok && concrete != nil && concrete.Manifest != nil {
		return concrete.Manifest.Clone(), nil
	}
	return engine.EmbeddedManifest()
}

// EngineVerify validates all cached engine installations.
func (m *Manager) EngineVerify(ctx context.Context) ([]engine.InstalledEngine, error) {
	return m.EngineManager.VerifyCached(ctx)
}

// EngineVerifySpec validates cached engine installations matching specStr (or
// all cached installations when specStr is empty), ignoring unrelated cached
// engine families/versions.
func (m *Manager) EngineVerifySpec(ctx context.Context, specStr string) ([]engine.InstalledEngine, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(specStr) == "" {
		return m.EngineManager.VerifyCached(ctx)
	}
	spec, err := sandbox.ValidateEngineSpec(specStr)
	if err != nil {
		return nil, err
	}
	items, err := m.EngineManager.ListInstalled()
	if err != nil {
		return nil, err
	}

	var matched []engine.InstalledEngine
	for _, item := range items {
		if item.Family == spec.Family && engineVersionCompatible(item.Version, spec.Version) {
			matched = append(matched, item)
		}
	}
	if len(matched) == 0 {
		return nil, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("no cached engine matching %s found", spec.String()),
			nil,
		).Because(sandbox.ReasonEngineNotFound)
	}

	if concrete, ok := m.EngineManager.(*engine.Manager); ok && concrete != nil {
		return matched, concrete.VerifyAll(ctx, matched)
	}
	for _, item := range matched {
		if !item.Verified {
			return matched, sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("%s: missing or invalid .verified sentinel", item.Key), nil)
		}
	}
	return matched, nil
}

// RunSupervisorLoop executes the hidden detached Mode B supervisor process.
func (m *Manager) RunSupervisorLoop(ctx context.Context, instanceID string, preferredPort int) error {
	return m.Supervisor.RunSupervisorLoop(ctx, instanceID, preferredPort)
}

// RunWatchdogLoop executes the hidden watch-first Mode A sidecar process.
func (m *Manager) RunWatchdogLoop(ctx context.Context, instanceID string, preferredPort int) error {
	return m.Supervisor.RunWatchdogLoop(ctx, instanceID, preferredPort)
}

// --- Internal Helpers ---

func (m *Manager) now() time.Time {
	if m != nil && m.Now != nil {
		return m.Now()
	}
	return time.Now().UTC()
}

func (m *Manager) driverFor(family string) (engine.Driver, error) {
	if m != nil && m.DriverFor != nil {
		return m.DriverFor(family)
	}
	return engine.DriverFor(family)
}

func (m *Manager) ensureTemplate(
	ctx context.Context,
	layout sandbox.Layout,
	driver engine.Driver,
	basedir string,
	spec sandbox.EngineSpec,
	cfg engine.TemplateConfig,
) (string, error) {
	if m != nil && m.EnsureTemplate != nil {
		return m.EnsureTemplate(ctx, layout, driver, basedir, spec, cfg)
	}
	return engine.EnsureGoldenTemplate(ctx, layout, driver, basedir, spec, cfg)
}

func (m *Manager) cloneDir(ctx context.Context, srcDir, dstDir string) (snapshot.CloneStats, error) {
	if m != nil && m.CloneDir != nil {
		return m.CloneDir(ctx, srcDir, dstDir)
	}
	return snapshot.CloneDir(ctx, srcDir, dstDir)
}

func (m *Manager) cowBackendName(dir string) string {
	if m != nil && m.CoWBackendName != nil {
		return m.CoWBackendName(dir)
	}
	return snapshot.BackendName(dir)
}

func (m *Manager) availableRAMMB() (int64, error) {
	if m != nil && m.AvailableRAMMB != nil {
		return m.AvailableRAMMB()
	}
	return procinfo.AvailableRAMMB()
}

func (m *Manager) probeFSCaseSensitive(dir string) (bool, error) {
	if m != nil && m.ProbeFSCaseSensitive != nil {
		return m.ProbeFSCaseSensitive(dir)
	}
	return sandbox.ProbeFSCaseSensitive(dir)
}

func (m *Manager) resolveEngine(ctx context.Context, spec sandbox.EngineSpec, engineDirOverride string, offline bool) (engine.ResolvedEngine, error) {
	if offline {
		if concrete, ok := m.EngineManager.(*engine.Manager); ok && concrete != nil && !concrete.Offline {
			cp := *concrete
			cp.Offline = true
			return cp.Resolve(ctx, spec, engineDirOverride)
		}
	}
	return m.EngineManager.Resolve(ctx, spec, engineDirOverride)
}

func (m *Manager) resolveClientBinary(ctx context.Context, inst sandbox.Instance, driver engine.Driver) (string, error) {
	if dir := strings.TrimSpace(inst.EngineDir); dir != "" {
		if bin, ok := driver.ClientBinary(dir); ok {
			return bin, nil
		}
	}

	goos := runtime.GOOS
	goarch := runtime.GOARCH
	if concrete, ok := m.EngineManager.(*engine.Manager); ok && concrete != nil {
		if strings.TrimSpace(concrete.GOOS) != "" {
			goos = strings.ToLower(strings.TrimSpace(concrete.GOOS))
		}
		if strings.TrimSpace(concrete.GOARCH) != "" {
			goarch = strings.ToLower(strings.TrimSpace(concrete.GOARCH))
		}
	}

	// Fast path: check verified cached engine directory directly so ambient
	// DBBOX_ENGINE_DIR cannot hijack an existing sandbox.
	if inst.Engine != "" && inst.Version != "" {
		cacheKey := engine.EngineCacheKey(inst.Engine, inst.Version, goos, goarch)
		cachedDir := filepath.Join(m.Layout.EnginesDir(), cacheKey)
		if fi, err := os.Stat(filepath.Join(cachedDir, ".verified")); err == nil && fi.Mode().IsRegular() {
			if bin, ok := driver.ClientBinary(cachedDir); ok {
				return bin, nil
			}
		}
	}

	if baseDir, ok := findVerifiedCachedBaseDir(m.EngineManager, inst.Engine, inst.Version, goos, goarch); ok {
		if bin, ok := driver.ClientBinary(baseDir); ok {
			return bin, nil
		}
	}

	// For real *engine.Manager, check system/Homebrew directly without reading
	// ambient DBBOX_ENGINE_DIR. For custom/mock EngineManager implementations,
	// delegate to m.resolveEngine.
	var resolveErr error
	if concrete, isConcrete := m.EngineManager.(*engine.Manager); isConcrete {
		spec := sandbox.EngineSpec{Family: inst.Engine, Version: inst.Version}
		if sysDir, ok := driver.DetectSystemInstall(spec); ok {
			if bin, ok := driver.ClientBinary(sysDir); ok {
				return bin, nil
			}
		}
		// The system may have been upgraded since the server was started.
		if newer, ok := concrete.FindNewerPatch(ctx, driver, spec); ok && newer.ClientBin != "" {
			return newer.ClientBin, nil
		}
	} else {
		resolved, err := m.resolveEngine(ctx, sandbox.EngineSpec{
			Family:  inst.Engine,
			Version: inst.Version,
		}, inst.EngineDir, true)
		resolveErr = err
		if err == nil {
			if bin := strings.TrimSpace(resolved.ClientBin); bin != "" {
				return bin, nil
			}
			if bin, ok := driver.ClientBinary(resolved.BaseDir); ok {
				return bin, nil
			}
		}
	}
	return "", sandbox.NewExitErrorWithHint(
		sandbox.ExitRuntime,
		fmt.Sprintf("could not locate %s client binary for sandbox %q", inst.Engine, inst.Name),
		"ensure the engine installation includes the mysql/mariadb client binary",
		resolveErr,
	)
}

func (m *Manager) checkMinFreeRAM(minFreeMB int) error {
	if minFreeMB <= 0 {
		return nil
	}
	availMB, err := m.availableRAMMB()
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

func (m *Manager) checkRecreateSnapshotsAllowed(ctx context.Context, existing sandbox.Instance, force bool) error {
	if force || m.Snapshotter == nil {
		return nil
	}
	ilock, refreshed, err := acquireExistingInstanceLock(ctx, m.Layout, existing.ID, existing.Name)
	if err != nil {
		if errors.Is(err, errInstanceRemovedConcurrently) {
			return nil
		}
		return err
	}
	snaps, serr := m.Snapshotter.List(m.Layout.InstanceDir(refreshed.ID))
	_ = ilock.Release()
	if serr != nil {
		return serr
	}
	if len(snaps) > 0 {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("cannot recreate sandbox %q: %d snapshot(s) exist", refreshed.Name, len(snaps)),
			"pass --force alongside --recreate to wipe existing snapshots",
			nil,
		)
	}
	return nil
}

func (m *Manager) reconcileIntent(instDir string) error {
	if m.Snapshotter != nil {
		return m.Snapshotter.ReconcileRestoreIntent(instDir)
	}
	return snapshot.ReconcileRestoreIntent(instDir)
}

func (m *Manager) buildUpResult(
	inst sandbox.Instance,
	rt sandbox.RuntimeState,
	bootMS, loadMS int64,
	action UpAction,
	copyMethod string,
	extraWarnings []string,
) (UpResult, error) {
	view, err := m.view(inst, rt)
	if err != nil {
		return UpResult{}, m.explainGone(inst.ID, inst.Name, err)
	}
	view.CopyMethod = firstNonEmpty(copyMethod, view.CopyMethod)
	if m.Snapshotter != nil {
		snaps, _ := m.Snapshotter.List(m.Layout.InstanceDir(inst.ID))
		view.SnapshotCount = len(snaps)
	}

	var warnings []string
	if w := sandbox.CheckWindowsPathLength(m.Layout.InstanceDir(inst.ID)); w != "" {
		warnings = append(warnings, w)
	}
	if strings.TrimSpace(rt.PortFallbackWarning) != "" {
		warnings = append(warnings, rt.PortFallbackWarning)
	}
	if rt.StopsWithCaller {
		warnings = append(warnings, "the server will be stopped together with this terminal or CI step, which does not let programs outlive it; use 'run' for a single command")
	}
	warnings = append(warnings, extraWarnings...)

	return UpResult{
		Sandbox:      view,
		Action:       action,
		Instance:     inst,
		RuntimeState: rt,
		BootMS:       bootMS,
		LoadMS:       loadMS,
		Warnings:     warnings,
	}, nil
}

func (m *Manager) readNamesTier1(ctx context.Context) (sandbox.NamesRegistry, error) {
	glock, err := flock.Acquire(ctx, m.Layout.GlobalLockPath())
	if err != nil {
		return sandbox.NamesRegistry{}, sandbox.NewExitError(sandbox.ExitRuntime, "acquire global lock", err)
	}
	defer func() { _ = glock.Release() }()
	_ = glock.WriteHolderInfo(os.Getpid())

	return readOrInitNamesRegistry(m.Layout.NamesPath())
}

func (m *Manager) lookupNamedInstance(ctx context.Context, name string, pruneIfDangling bool) (sandbox.Instance, bool, error) {
	glock, err := flock.Acquire(ctx, m.Layout.GlobalLockPath())
	if err != nil {
		return sandbox.Instance{}, false, sandbox.NewExitError(sandbox.ExitRuntime, "acquire global lock", err)
	}
	_ = glock.WriteHolderInfo(os.Getpid())

	reg, err := readOrInitNamesRegistry(m.Layout.NamesPath())
	if err != nil {
		_ = glock.Release()
		return sandbox.Instance{}, false, err
	}
	id, ok := reg.Names[name]
	if !ok {
		_ = glock.Release()
		return sandbox.Instance{}, false, nil
	}
	if !isValidInstanceID(id) {
		if pruneIfDangling {
			delete(reg.Names, name)
			_ = sandbox.WriteNamesRegistry(m.Layout.NamesPath(), reg)
		}
		_ = glock.Release()
		return sandbox.Instance{}, false, nil
	}

	inst, err := loadInstance(m.Layout, id, name)
	if err != nil {
		if errors.Is(err, errInstanceRemovedConcurrently) {
			if pruneIfDangling && isDangling(m.Layout, id) {
				delete(reg.Names, name)
				_ = sandbox.WriteNamesRegistry(m.Layout.NamesPath(), reg)
			}
			_ = glock.Release()
			return sandbox.Instance{}, false, nil
		}
		_ = glock.Release()
		return sandbox.Instance{}, false, err
	}

	_ = glock.Release()
	return inst, true, nil
}

// findSandbox returns a sandbox that is registered under that name, or one that this
// Manager runs with RunEphemeral.
func (m *Manager) findSandbox(ctx context.Context, name string) (sandbox.Instance, bool, error) {
	if id, ok := m.running.Load(name); ok {
		inst, err := loadInstance(m.Layout, id.(string), name)
		return inst, err == nil, err
	}
	return m.lookupNamedInstance(ctx, name, false)
}

var errInstanceRemovedConcurrently = errors.New("sandbox removed concurrently")

// loadInstance reads the instance.json of the sandbox registered as name. The
// error is errInstanceRemovedConcurrently when there is no such instance, and
// says how to get rid of a damaged one.
func loadInstance(layout sandbox.Layout, id, name string) (sandbox.Instance, error) {
	inst, err := sandbox.LoadInstance(layout, id)
	if errors.Is(err, os.ErrNotExist) {
		if exists, exErr := sandbox.InstanceExists(layout, id); exErr == nil && !exists {
			return sandbox.Instance{}, unknownSandbox(name, errInstanceRemovedConcurrently)
		}
		// Without the lock: another command may have finished creating it just now.
		inst, err = sandbox.LoadInstance(layout, id)
	}
	return inst, damagedInstance(name, err)
}

func unknownSandbox(name string, err error) *sandbox.ExitError {
	return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox %q", name), err).Because(sandbox.ReasonNotFound)
}

// explainGone replaces the error of reading a file of a sandbox that another command
// has removed meanwhile.
func (m *Manager) explainGone(id, name string, err error) error {
	if !errors.Is(err, os.ErrNotExist) || fileExists(m.Layout.InstanceDir(id)) {
		return err
	}
	return unknownSandbox(name, errInstanceRemovedConcurrently)
}

func notRunning(name string, state sandbox.InstanceState) *sandbox.ExitError {
	return sandbox.NewExitErrorWithHint(
		sandbox.ExitRuntime,
		fmt.Sprintf("sandbox %q is not running (state: %s)", name, state),
		"start the sandbox with 'up' first",
		nil,
	).Because(sandbox.ReasonNotRunning)
}

// damagedInstance adds to an error about a state file how to get rid of the
// sandbox. An error that has a hint of its own stays as it is.
func damagedInstance(name string, err error) error {
	if err == nil || errors.Is(err, sandbox.ErrNewerState) || errors.Is(err, sandbox.ErrWrongInstance) {
		return err
	}
	return sandbox.NewExitErrorWithHint(
		sandbox.ExitRuntime,
		fmt.Sprintf("sandbox %q is damaged", name),
		fmt.Sprintf("repair the file, or delete the sandbox with 'rm %s --force'", name),
		err,
	)
}

// acquireExistingInstanceLock acquires Tier 2 instance.lock and reads the
// instance under it.
func acquireExistingInstanceLock(ctx context.Context, layout sandbox.Layout, id, name string) (*flock.FileLock, sandbox.Instance, error) {
	if !isValidInstanceID(id) {
		return nil, sandbox.Instance{}, unknownSandbox(name, errInstanceRemovedConcurrently)
	}
	ilock, err := flock.Acquire(ctx, layout.InstanceLockPath(id))
	if err != nil {
		return nil, sandbox.Instance{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("acquire sandbox lock for %q", name), err)
	}
	_ = ilock.WriteHolderInfo(os.Getpid())

	inst, err := loadInstance(layout, id, name)
	if err != nil {
		_ = ilock.Release()
		return nil, sandbox.Instance{}, err
	}
	return ilock, inst, nil
}

// waitForInstanceLock is acquireExistingInstanceLock for commands that say what
// they wait for.
func (m *Manager) waitForInstanceLock(ctx context.Context, inst sandbox.Instance) (*flock.FileLock, sandbox.Instance, error) {
	defer waiting.Note(m.Options.Progress, fmt.Sprintf("waiting for another command that works on sandbox %q", inst.Name))()
	return acquireExistingInstanceLock(ctx, m.Layout, inst.ID, inst.Name)
}

// isDangling reports whether id is no instance (any more) and nobody is creating
// it. It looks under the Tier 2 instance.lock, which a creation holds from before
// the folder exists until instance.json is written. Safe to call while holding
// Tier 1 global.lock (strictly Tier 1 -> Tier 2).
func isDangling(layout sandbox.Layout, id string) bool {
	if !isValidInstanceID(id) {
		return true
	}
	lock, ok, err := flock.TryAcquire(layout.InstanceLockPath(id))
	if err != nil || !ok {
		return false
	}
	defer func() { _ = lock.Release() }()
	exists, err := sandbox.InstanceExists(layout, id)
	return err == nil && !exists
}

// lockNewInstanceID returns an unused instance ID together with its Tier 2
// lock. The lock is held before the folder exists: a folder without
// instance.json whose lock is free belongs to nobody.
func (m *Manager) lockNewInstanceID() (string, *flock.FileLock, error) {
	for i := 0; i < 32; i++ {
		id, err := sandbox.GenerateID()
		if err != nil {
			return "", nil, sandbox.NewExitError(sandbox.ExitStateIO, "generate sandbox ID", err)
		}
		ilock, ok, err := flock.TryAcquire(m.Layout.InstanceLockPath(id))
		if err != nil {
			return "", nil, sandbox.NewExitError(sandbox.ExitRuntime, "acquire sandbox lock for sandbox creation", err)
		}
		if !ok {
			continue
		}
		if _, err := os.Lstat(m.Layout.InstanceDir(id)); errors.Is(err, os.ErrNotExist) {
			_ = ilock.WriteHolderInfo(os.Getpid())
			return id, ilock, nil
		}
		_ = ilock.Release()
	}
	return "", nil, sandbox.NewExitError(sandbox.ExitRuntime, "failed to allocate unique sandbox ID", nil)
}

func readOrInitNamesRegistry(path string) (sandbox.NamesRegistry, error) {
	reg, err := sandbox.ReadNamesRegistry(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sandbox.NamesRegistry{
				SchemaVersion: sandbox.StateSchemaVersion,
				Names:         make(map[string]string),
			}, nil
		}
		return sandbox.NamesRegistry{}, err
	}
	if reg.Names == nil {
		reg.Names = make(map[string]string)
	}
	return reg, nil
}

func checkImmutableFlagConflicts(existing sandbox.Instance, opts UpOptions) error {
	const hint = "pass --recreate to rebuild this sandbox with new settings"
	if strings.TrimSpace(opts.FromDump) != "" {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("cannot apply --from to existing sandbox %q without --recreate", existing.Name),
			hint,
			nil,
		).Because(sandbox.ReasonExists)
	}
	if strings.TrimSpace(opts.SnapAfterLoad) != "" {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("cannot apply --snap-after-load to existing sandbox %q without --recreate", existing.Name),
			hint,
			nil,
		)
	}
	if strings.TrimSpace(opts.Engine) != "" {
		reqSpec, err := sandbox.ValidateEngineSpec(opts.Engine)
		if err != nil {
			return err
		}
		fits := engineVersionCompatible(existing.Version, reqSpec.Version) || existing.EngineDir != "" && givenServerFits(existing.Version, reqSpec.Version)
		if reqSpec.Family != existing.Engine || !fits {
			return sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				fmt.Sprintf("cannot change --engine on existing sandbox %q (current %s@%s, requested %s)", existing.Name, existing.Engine, existing.Version, reqSpec.String()),
				hint,
				nil,
			)
		}
	}
	if strings.TrimSpace(opts.Database) != "" && opts.Database != existing.Database {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("cannot change --db on existing sandbox %q (current %q, requested %q)", existing.Name, existing.Database, opts.Database),
			hint,
			nil,
		)
	}
	if opts.LCTN != nil && *opts.LCTN != existing.LCTN {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("cannot change --lower-case-table-names on existing sandbox %q (current %d, requested %d)", existing.Name, existing.LCTN, *opts.LCTN),
			hint,
			nil,
		)
	}
	return nil
}

func engineVersionCompatible(existingVersion, requestedVersion string) bool {
	return sandbox.VersionMatches(existingVersion, requestedVersion)
}

func applyMutableUpFlags(inst *sandbox.Instance, opts UpOptions, now time.Time) {
	if strings.TrimSpace(opts.RAM) != "" {
		inst.RAM = opts.RAM
	}
	if opts.CPUs > 0 || opts.CPUsGiven {
		inst.CPUs = opts.CPUs
	}
	if opts.Port > 0 {
		inst.PinnedPort = opts.Port
	} else if opts.PortGiven && inst.PinnedPort > 0 {
		if inst.LastPort == inst.PinnedPort {
			inst.LastPort = 0 // the next start would take it again
		}
		inst.PinnedPort = 0
	}
	if strings.TrimSpace(opts.SQLMode) != "" || opts.SQLModeGiven {
		inst.SQLMode = opts.SQLMode
	}
	if strings.TrimSpace(opts.Timezone) != "" {
		inst.Timezone = opts.Timezone
	}
	if strings.TrimSpace(opts.TTL) != "" {
		inst.TTL = opts.TTL
	}
	if strings.TrimSpace(opts.IdleTTL) != "" {
		inst.IdleTTL = opts.IdleTTL
	}
	if strings.TrimSpace(opts.BootTimeout) != "" {
		inst.BootTimeout = opts.BootTimeout
	}
	if opts.MinFreeRAMMB > 0 || opts.MinFreeRAMGiven {
		inst.MinFreeRAMMB = opts.MinFreeRAMMB
	}
	if strings.TrimSpace(opts.EngineDir) != "" {
		inst.EngineDir = opts.EngineDir
	}
	inst.UpdatedAt = now
}

func resolveProjectDir(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return filepath.Clean(s)
	}
	if cwd, err := os.Getwd(); err == nil {
		return filepath.Clean(cwd)
	}
	return ""
}

func resolveInstanceName(explicitName, projectDir string) (name string, inferred bool, err error) {
	if explicitName != "" {
		if err := sandbox.ValidateName(explicitName); err != nil {
			return "", false, err
		}
		return explicitName, false, nil
	}
	if projectDir == "" {
		return "", false, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"unable to infer sandbox name from current working directory",
			"pass --name <name> explicitly",
			nil,
		)
	}
	base := filepath.Base(projectDir)
	if err := sandbox.ValidateName(base); err != nil {
		return "", false, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("inferred directory name %q is not a valid sandbox name", base),
			"pass --name <valid-name> explicitly",
			err,
		)
	}
	return base, true, nil
}

func validateDurationFlag(flagName, raw string, allowZero bool) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("invalid %s duration %q", flagName, raw),
			"use Go duration syntax such as 45s, 10m, or 2h",
			err,
		)
	}
	if d < 0 || (!allowZero && d == 0) {
		return sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid %s duration %q: must be positive", flagName, raw), nil)
	}
	return nil
}

func hasPositiveDuration(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0" || s == "0s" {
		return false
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return true
	}
	return d > 0
}

func validateRole(role sandbox.Role) error {
	switch role {
	case sandbox.RoleRW, sandbox.RoleRO, sandbox.RoleAdmin:
		return nil
	default:
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("unsupported role %q", role),
			"use one of: rw, ro, admin",
			nil,
		)
	}
}

func roleCredentials(inst sandbox.Instance, creds sandbox.Credentials, role sandbox.Role) (user, password, dbName string) {
	switch role {
	case sandbox.RoleRO:
		return firstNonEmpty(creds.ROUser, "dbbox_ro"), creds.ROPassword, inst.Database
	case sandbox.RoleAdmin:
		return firstNonEmpty(creds.AdminUser, "dbbox_admin"), creds.AdminPassword, ""
	default:
		return firstNonEmpty(creds.RWUser, "dbbox_rw"), creds.RWPassword, inst.Database
	}
}

func writeSQLDefaultsFile(tmpDir, user, password, host string, portNum int, socketPath string) (string, error) {
	if socketPath == "" && host != "127.0.0.1" {
		return "", sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("SQL client defaults file refuses non-loopback host %q (only 127.0.0.1 is allowed)", host),
			nil,
		)
	}
	if containsControlOrNewline(user) || containsControlOrNewline(password) ||
		containsControlOrNewline(host) || containsControlOrNewline(socketPath) {
		return "", sandbox.NewExitError(
			sandbox.ExitRefusal,
			"invalid control character in SQL client defaults file parameter",
			nil,
		)
	}
	if err := sandbox.EnsureOwnerOnlyDir(tmpDir); err != nil {
		return "", sandbox.NewExitError(sandbox.ExitStateIO, "prepare tmp directory for SQL defaults file", err)
	}
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "generate random SQL defaults file suffix", err)
	}
	cnfPath := filepath.Join(tmpDir, "sql-"+hex.EncodeToString(rnd[:])+".cnf")

	f, err := os.OpenFile(cnfPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "create temporary SQL defaults file", err)
	}
	if err := sandbox.EnforceOwnerOnlyFile(cnfPath); err != nil {
		_ = f.Close()
		_ = sandbox.RemoveWithRetry(cnfPath)
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "enforce owner-only permissions on temporary SQL defaults file", err)
	}

	var b strings.Builder
	b.WriteString("[client]\n")
	b.WriteString("user=" + escapeCNFValue(user) + "\n")
	b.WriteString("password=" + escapeCNFValue(password) + "\n")
	if socketPath != "" {
		b.WriteString("socket=" + escapeCNFValue(socketPath) + "\n")
	} else {
		b.WriteString("host=" + escapeCNFValue(host) + "\n")
		if portNum > 0 {
			b.WriteString("port=" + strconv.Itoa(portNum) + "\n")
		}
	}

	if _, err := io.WriteString(f, b.String()); err != nil {
		_ = f.Close()
		_ = sandbox.RemoveWithRetry(cnfPath)
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "write temporary SQL defaults file", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = sandbox.RemoveWithRetry(cnfPath)
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "sync temporary SQL defaults file", err)
	}
	if err := f.Close(); err != nil {
		_ = sandbox.RemoveWithRetry(cnfPath)
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "close temporary SQL defaults file", err)
	}
	return cnfPath, nil
}

func containsControlOrNewline(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7F {
			return true
		}
	}
	return false
}

func escapeCNFValue(v string) string {
	escaped := strings.ReplaceAll(v, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func scrubDBClientEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, entry := range environ {
		upper := strings.ToUpper(envEntryKey(entry))
		if strings.HasPrefix(upper, "MYSQL_") ||
			strings.HasPrefix(upper, "MARIADB_") ||
			strings.HasPrefix(upper, "LIBMYSQL_") {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func envEntryKey(entry string) string {
	if idx := strings.IndexByte(entry, '='); idx >= 0 {
		return entry[:idx]
	}
	return entry
}

func mariadbSupportsSandboxFlag(version string) bool {
	parts := strings.Split(strings.TrimSpace(version), ".")
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	if major > 11 || (major == 11 && minor >= 4) {
		return true
	}
	if major == 10 && minor == 11 {
		if len(parts) == 2 {
			return true
		}
		patch, err3 := strconv.Atoi(parts[2])
		return err3 == nil && patch >= 8
	}
	return false
}

func isValidInstanceID(id string) bool {
	if len(id) != 8 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func fileSize(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Size()
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func nonNegativeMS(d time.Duration) int64 {
	if d < 0 {
		return 0
	}
	return d.Milliseconds()
}
