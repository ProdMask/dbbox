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
	"time"

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/engine"
	"github.com/ProdMask/dbbox/pkg/sandbox/flock"
	"github.com/ProdMask/dbbox/pkg/sandbox/loader"
	"github.com/ProdMask/dbbox/pkg/sandbox/port"
	"github.com/ProdMask/dbbox/pkg/sandbox/procinfo"
	"github.com/ProdMask/dbbox/pkg/sandbox/snapshot"
	"github.com/ProdMask/dbbox/pkg/sandbox/supervisor"
)

const (
	defaultEngineSpec  = "mysql@8.4"
	defaultDatabase    = "app"
	defaultRAM         = "64M"
	defaultTimezone    = "+00:00"
	defaultBootTimeout = "45s"
)

// EngineManager abstracts engine binary resolution and cache management.
// *engine.Manager implements this interface directly.
type EngineManager interface {
	Resolve(ctx context.Context, spec sandbox.EngineSpec, engineDirOverride string) (engine.ResolvedEngine, error)
	Install(ctx context.Context, spec sandbox.EngineSpec) (engine.ResolvedEngine, error)
	ListInstalled() ([]engine.InstalledEngine, error)
	VerifyCached() ([]engine.InstalledEngine, error)
	RemoveCached(spec sandbox.EngineSpec, pruneTemplates bool) error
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

	// Optional overrides for deterministic testing.
	Now                  func() time.Time
	EnsureTemplate       func(ctx context.Context, layout sandbox.Layout, driver engine.Driver, basedir string, spec sandbox.EngineSpec, cfg engine.TemplateConfig) (string, error)
	CloneDir             func(ctx context.Context, srcDir, dstDir string) (snapshot.CloneStats, error)
	CoWBackendName       func(dir string) string
	AvailableRAMMB       func() (int64, error)
	ProbeFSCaseSensitive func(dir string) (bool, error)
	DriverFor            func(family string) (engine.Driver, error)
}

// UpOptions configures Manager.Up.
type UpOptions struct {
	Name       string
	ProjectDir string
	Engine     string
	EngineDir  string
	// DefaultEngine supplies a fallback engine spec (e.g. from DBBOX_ENGINE /
	// config) applied ONLY during fresh creation or --recreate when Engine is
	// empty. It is never applied as an explicit flag change on existing sandboxes.
	DefaultEngine string
	// DefaultEngineDir supplies a fallback engine basedir (e.g. from
	// DBBOX_ENGINE_DIR / config) applied ONLY during fresh creation or --recreate
	// when EngineDir is empty. It is never applied to existing sandboxes.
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
	// StripDefiner strips DEFINER=... and rewrites SQL SECURITY DEFINER to
	// INVOKER during --from loads (CLI defaults this to true).
	StripDefiner bool
	KeepOnError  bool
	Offline      bool
	AllowStdin   bool
	// Stdin optionally overrides os.Stdin when FromDump == "-".
	Stdin io.Reader
	// OnEphemeralReady optionally runs while an Ephemeral Up instance is live.
	OnEphemeralReady func(UpResult) error
}

// DefaultUpOptions returns recommended default UpOptions for CLI wiring.
// Unset configuration fields remain empty so attaching to or restarting an
// existing sandbox never triggers spurious immutable-flag conflicts; fresh
// creation and --recreate apply built-in defaults inside prepareFreshArtifacts.
func DefaultUpOptions() UpOptions {
	return UpOptions{
		StripDefiner: true,
	}
}

// UpResult summarizes a live or newly booted sandbox instance.
type UpResult struct {
	Instance        sandbox.Instance     `json:"instance"`
	RuntimeState    sandbox.RuntimeState `json:"runtime"`
	DSNRedacted     string               `json:"dsn_redacted"`
	DSNRORedacted   string               `json:"dsn_ro_redacted"`
	CredentialsFile string               `json:"credentials_file"`
	CoWBackend      string               `json:"cow_backend"`
	BootMS          int64                `json:"boot_ms"`
	LoadMS          int64                `json:"load_ms,omitempty"`
	Attached        bool                 `json:"attached,omitempty"`
	Recreated       bool                 `json:"recreated,omitempty"`
	Warnings        []string             `json:"warnings,omitempty"`
}

// DownOptions configures Manager.Down.
type DownOptions struct {
	Name        string
	ProjectDir  string
	All         bool
	Remove      bool
	Force       bool
	SlowQuiesce bool
	Timeout     time.Duration
}

// DownResult reports which sandboxes were stopped and/or removed.
type DownResult struct {
	Stopped []string `json:"stopped,omitempty"`
	Removed []string `json:"removed,omitempty"`
}

// InstanceSummary summarizes a registered sandbox for Manager.List.
type InstanceSummary struct {
	Instance      sandbox.Instance     `json:"instance"`
	RuntimeState  sandbox.RuntimeState `json:"runtime"`
	SnapshotCount int                  `json:"snapshot_count"`
}

// InstanceDetail provides full redacted status and snapshot metadata for
// Manager.Inspect.
type InstanceDetail struct {
	Instance        sandbox.Instance       `json:"instance"`
	RuntimeState    sandbox.RuntimeState   `json:"runtime"`
	Snapshots       []sandbox.SnapshotMeta `json:"snapshots"`
	DSNRedacted     string                 `json:"dsn_redacted,omitempty"`
	DSNRORedacted   string                 `json:"dsn_ro_redacted,omitempty"`
	CredentialsFile string                 `json:"credentials_file"`
	CoWBackend      string                 `json:"cow_backend"`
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
	Role              sandbox.Role
	ExportDatabaseURL bool
}

// PruneOptions configures Manager.Prune.
type PruneOptions struct {
	OlderThan time.Duration
	DryRun    bool
}

// PruneResult summarizes garbage-collection actions performed (or planned in
// DryRun mode) by Manager.Prune.
type PruneResult struct {
	DryRun              bool     `json:"dry_run"`
	ReconciledIntents   []string `json:"reconciled_intents,omitempty"`
	StoppedOrphans      []string `json:"stopped_orphans,omitempty"`
	CleanedOrphanDirs   []string `json:"cleaned_orphan_dirs,omitempty"`
	RemovedInstances    []string `json:"removed_instances,omitempty"`
	SkippedLocked       []string `json:"skipped_locked,omitempty"`
	PrunedDanglingNames []string `json:"pruned_dangling_names,omitempty"`
	PrunedPortCount     int      `json:"pruned_port_count,omitempty"`
}

// New resolves the sandbox layout and wires default EngineManager, Supervisor,
// Snapshotter, and Loader components.
func New(opts sandbox.Options) (*Manager, error) {
	layout, err := sandbox.ResolveLayout(opts)
	if err != nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "resolve sandbox directory layout", err)
	}

	selfCmd, watchCmd, err := resolveSelfAndWatchCmds(opts.SelfCmd)
	if err != nil {
		return nil, err
	}

	engMgr := &engine.Manager{Layout: layout}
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
		ReconcileIntent: func(instDir string) error {
			if mgr.Snapshotter != nil {
				return mgr.Snapshotter.ReconcileRestoreIntent(instDir)
			}
			return snapshot.ReconcileRestoreIntent(instDir)
		},
	}
	mgr.Supervisor = supMgr

	snapMgr := &snapshot.Manager{
		Layout: layout,
		Status: func(ctx context.Context, inst sandbox.Instance) (sandbox.RuntimeState, error) {
			return mgr.Supervisor.Status(ctx, inst)
		},
		Stop: func(ctx context.Context, inst sandbox.Instance, fast bool) error {
			return mgr.Supervisor.Stop(ctx, inst, supervisor.StopOpts{Fast: fast})
		},
		Restart: func(ctx context.Context, inst sandbox.Instance, preferredPort int) (sandbox.RuntimeState, error) {
			return mgr.Supervisor.StartDetached(ctx, inst, preferredPort)
		},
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

	// Inspect whether a named instance already exists (brief Tier 1 read only).
	existingInst, exists, err := m.lookupNamedInstance(ctx, name, true)
	if err != nil {
		return UpResult{}, err
	}

	if exists {
		// Cross-directory CWD basename collision guard (applies to attach, restart, and recreate).
		if nameInferred {
			if err := sandbox.CheckProjectDirCollision(existingInst, projectDir); err != nil {
				return UpResult{}, err
			}
		}

		if !opts.Recreate {
			return m.upExisting(ctx, existingInst, opts)
		}

		return m.upRecreate(ctx, existingInst, name, projectDir, nameInferred, opts, fsCaseSensitive, resolvedLCTN)
	}

	return m.upCreateFresh(ctx, name, projectDir, opts, fsCaseSensitive, resolvedLCTN, false)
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

	if opts.FromDump == "-" && !opts.NoScan {
		return false, 0, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"reading dump from stdin ('-') requires --no-scan",
			"pass --no-scan to stream from stdin without pre-flight scanning, or write the dump to a file",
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
	if opts.CPUs < 0 {
		return false, 0, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid --cpus %d: must be >= 0", opts.CPUs), nil)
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
		validatedEngineDir = firstNonEmpty(resolved.BaseDir, filepath.Clean(dir))
	}

	rt, err := m.Supervisor.Status(ctx, existing)
	if err != nil {
		return UpResult{}, err
	}

	// Idempotent attach when already running.
	if rt.State == sandbox.StateRunning {
		return m.buildUpResult(existing, rt, 0, 0, true, false, "", nil)
	}

	// Stopped or crashed: acquire Tier 2 instance.lock (without resurrecting a
	// concurrently removed directory), reconcile intent, apply mutable flags,
	// persist instance.json, RELEASE instance.lock, then boot.
	instDir := m.Layout.InstanceDir(existing.ID)
	ilock, refreshed, err := acquireExistingInstanceLock(ctx, m.Layout, existing.ID, existing.Name)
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
			return UpResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", existing.Name), err)
		}
		return UpResult{}, err
	}

	rt, err = m.Supervisor.Status(ctx, existing)
	if err != nil {
		return UpResult{}, err
	}
	if rt.State == sandbox.StateRunning {
		lockReleased = true
		_ = ilock.Release()
		return m.buildUpResult(existing, rt, 0, 0, true, false, "", nil)
	}

	var extraWarnings []string
	if rt.State == sandbox.StateCrashed && strings.TrimSpace(rt.LastCrashSummary) != "" {
		extraWarnings = append(extraWarnings, fmt.Sprintf("recovering from previous crash: %s", rt.LastCrashSummary))
	}

	mutableOpts := opts
	if validatedEngineDir != "" {
		mutableOpts.EngineDir = validatedEngineDir
	}
	applyMutableUpFlags(&existing, mutableOpts, m.now())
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
		return UpResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "release instance lock before restart", err)
	}

	bootStart := m.now()
	newRT, err := m.Supervisor.StartDetached(ctx, existing, preferredPort)
	if err != nil {
		return UpResult{}, err
	}
	bootMS := nonNegativeMS(m.now().Sub(bootStart))

	if refreshed, rerr := sandbox.ReadInstance(m.Layout.InstanceJSONPath(existing.ID)); rerr == nil {
		existing = refreshed
	}

	return m.buildUpResult(existing, newRT, bootMS, 0, false, false, "", extraWarnings)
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

	// Tear down existing instance under Tier 2 instance.lock (without
	// resurrecting a concurrently removed directory).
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
	oldPort := rt.Port
	if oldPort == 0 {
		oldPort = existing.LastPort
	}

	if rt.State == sandbox.StateRunning {
		if err := m.Supervisor.Stop(ctx, existing, supervisor.StopOpts{Fast: true, Force: opts.Force}); err != nil {
			_ = ilock.Release()
			return UpResult{}, err
		}
	}

	if err := removeInstanceDirSafely(instDir, ilock); err != nil {
		return UpResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("remove existing sandbox %q during recreate", existing.Name), err)
	}

	// Strictly AFTER releasing Tier 2 instance.lock: free old port and remove
	// old name mapping under Tier 1 global.lock.
	if oldPort > 0 {
		_ = m.Supervisor.ReleasePort(ctx, oldPort, existing.ID)
	}
	if err := m.removeNameMappingTier1(ctx, name, existing.ID); err != nil {
		return UpResult{}, err
	}

	return m.executeFreshCreation(ctx, name, projectDir, opts, prep, true)
}

type freshPrep struct {
	spec       sandbox.EngineSpec
	driver     engine.Driver
	resolved   engine.ResolvedEngine
	version    string
	database   string
	ram        string
	timezone   string
	bootTO     string
	lctn       int
	tplDataDir string
	gateResult sandbox.GateResult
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

	// Step 2: Pre-validate --from existence & readability + Pass 1 LoadGate
	// BEFORE engine resolution, tearing down --recreate, or touching names.json.
	var gateRes sandbox.GateResult
	if opts.FromDump != "" {
		if opts.FromDump != "-" {
			lowerDump := strings.ToLower(opts.FromDump)
			if strings.HasSuffix(lowerDump, ".zst") || strings.HasSuffix(lowerDump, ".zstd") {
				return freshPrep{}, sandbox.NewExitErrorWithHint(
					sandbox.ExitUsage,
					"zstd (.zst) dumps are not supported in v0.1",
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
			f, openErr := os.Open(opts.FromDump)
			if openErr != nil {
				return freshPrep{}, sandbox.NewExitError(
					sandbox.ExitRuntime,
					fmt.Sprintf("dump file %q is not readable", opts.FromDump),
					openErr,
				)
			}
			_ = f.Close()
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
	engineDirOverride := firstNonEmpty(opts.EngineDir, opts.DefaultEngineDir)
	resolved, err := m.resolveEngine(ctx, spec, engineDirOverride, opts.Offline)
	if err != nil {
		return freshPrep{}, err
	}
	version := firstNonEmpty(resolved.Spec.Version, spec.Version)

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
		spec:       spec,
		driver:     driver,
		resolved:   resolved,
		version:    version,
		database:   dbName,
		ram:        ram,
		timezone:   tz,
		bootTO:     bootTO,
		lctn:       resolvedLCTN,
		tplDataDir: tplDataDir,
		gateResult: gateRes,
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

	// Step 4: Acquire Tier 1 global.lock -> register name -> create <inst> ->
	// acquire Tier 2 instance.lock (strictly Tier 1 -> Tier 2!) -> release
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
		if isValidInstanceID(existingID) {
			if _, stErr := os.Stat(m.Layout.InstanceJSONPath(existingID)); stErr == nil {
				_ = glock.Release()
				return UpResult{}, sandbox.NewExitErrorWithHint(
					sandbox.ExitUsage,
					fmt.Sprintf("sandbox %q already exists", name),
					"use a different --name or pass --recreate",
					nil,
				)
			}
			// Never treat a names.json entry as dangling while its Tier 2 lock is held.
			if isInstanceLocked(m.Layout, existingID) {
				_ = glock.Release()
				return UpResult{}, sandbox.NewExitErrorWithHint(
					sandbox.ExitUsage,
					fmt.Sprintf("sandbox creation already in progress for %q", name),
					"wait for the concurrent creation to complete or pass a different --name",
					nil,
				)
			}
		}
		delete(namesReg.Names, name)
	}

	id, err := m.allocateUniqueInstanceID()
	if err != nil {
		_ = glock.Release()
		return UpResult{}, err
	}
	instDir := m.Layout.InstanceDir(id)
	if err := sandbox.EnsureOwnerOnlyDir(instDir); err != nil {
		_ = glock.Release()
		return UpResult{}, sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("create instance directory %q", instDir), err)
	}

	ilock, err := flock.Acquire(ctx, m.Layout.InstanceLockPath(id))
	if err != nil {
		_ = sandbox.RemoveAllWithRetry(instDir)
		_ = glock.Release()
		return UpResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "acquire instance lock for sandbox creation", err)
	}
	_ = ilock.WriteHolderInfo(os.Getpid())

	namesReg.Names[name] = id
	if err := sandbox.WriteNamesRegistry(m.Layout.NamesPath(), namesReg); err != nil {
		_ = removeInstanceDirSafely(instDir, ilock)
		_ = glock.Release()
		return UpResult{}, err
	}

	// Release Tier 1 global.lock immediately while holding Tier 2 instance.lock.
	if err := glock.Release(); err != nil {
		_ = removeInstanceDirSafely(instDir, ilock)
		_ = m.removeNameMappingTier1(context.Background(), name, id)
		return UpResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "release global lock after registration", err)
	}

	now := m.now()
	storedEngineDir := ""
	if strings.TrimSpace(firstNonEmpty(opts.EngineDir, opts.DefaultEngineDir)) != "" || prep.resolved.Source == "override" {
		storedEngineDir = prep.resolved.BaseDir
	}

	inst := sandbox.Instance{
		SchemaVersion: sandbox.StateSchemaVersion,
		ID:            id,
		Name:          name,
		ProjectDir:    projectDir,
		Engine:        prep.resolved.Spec.Family,
		Version:       prep.version,
		EngineDir:     storedEngineDir,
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
		Provenance:    sandbox.ProvenanceEmpty,
		OwnerID:       ownerID,
		Bootstrapped:  false,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	cloneStats, initErr := m.populateInstanceDir(ctx, inst, creds, prep.tplDataDir)
	if initErr != nil {
		_ = removeInstanceDirSafely(instDir, ilock)
		_ = m.removeNameMappingTier1(context.Background(), name, id)
		return UpResult{}, initErr
	}

	// Strictly release Tier 2 instance.lock BEFORE spawning detached supervisor.
	if err := ilock.Release(); err != nil {
		return UpResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "release instance lock before boot", err)
	}

	// Step 5: Boot via detached supervisor.
	bootStart := m.now()
	rt, bootErr := m.Supervisor.StartDetached(ctx, inst, opts.Port)
	if bootErr != nil {
		if !opts.KeepOnError {
			m.rollbackNewInstance(inst, 0)
		}
		return UpResult{}, bootErr
	}
	bootMS := nonNegativeMS(m.now().Sub(bootStart))

	if refreshed, rerr := sandbox.ReadInstance(m.Layout.InstanceJSONPath(inst.ID)); rerr == nil {
		inst = refreshed
	}

	// Step 6: Optional --from dump load (Pass 2 sanitizer + Pass 3 client exec).
	var loadMS int64
	if opts.FromDump != "" {
		loadStart := m.now()
		loadErr := m.loadDumpIntoInstance(ctx, inst, rt, creds, prep, opts)
		loadMS = nonNegativeMS(m.now().Sub(loadStart))
		if loadErr != nil {
			if !opts.KeepOnError {
				m.rollbackNewInstance(inst, rt.Port)
			}
			return UpResult{}, loadErr
		}

		// Record verified/scanned provenance under Tier 2 instance.lock.
		prov := prep.gateResult.Provenance
		if prov == "" {
			prov = sandbox.ProvenanceUnverifiedLocal
		}
		if err := m.updateProvenanceUnderLock(ctx, inst.ID, prov, &inst); err != nil {
			if !opts.KeepOnError {
				m.rollbackNewInstance(inst, rt.Port)
			}
			return UpResult{}, err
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

	return m.buildUpResult(inst, rt, bootMS, loadMS, false, recreated, cloneStats.Backend, nil)
}

func (m *Manager) populateInstanceDir(ctx context.Context, inst sandbox.Instance, creds sandbox.Credentials, tplDataDir string) (snapshot.CloneStats, error) {
	cloneStats, err := m.cloneDir(ctx, tplDataDir, m.Layout.DataDir(inst.ID))
	if err != nil {
		return snapshot.CloneStats{}, sandbox.NewExitError(sandbox.ExitRuntime, "clone golden template into instance datadir", err)
	}
	if err := sandbox.EnsureOwnerOnlyDir(m.Layout.TmpDir(inst.ID)); err != nil {
		return snapshot.CloneStats{}, sandbox.NewExitError(sandbox.ExitStateIO, "create instance tmp directory", err)
	}
	if err := sandbox.EnsureOwnerOnlyDir(m.Layout.LogsDir(inst.ID)); err != nil {
		return snapshot.CloneStats{}, sandbox.NewExitError(sandbox.ExitStateIO, "create instance logs directory", err)
	}
	if err := ensureReadOnlyEmptyDir(m.Layout.EmptyDir(inst.ID)); err != nil {
		return snapshot.CloneStats{}, sandbox.NewExitError(sandbox.ExitStateIO, "create instance empty directory", err)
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
) error {
	clientBin := strings.TrimSpace(prep.resolved.ClientBin)
	if clientBin == "" {
		clientBin, _ = prep.driver.ClientBinary(prep.resolved.BaseDir)
	}
	if clientBin == "" {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("bundled %s client binary not found under %q for --from dump load", inst.Engine, prep.resolved.BaseDir),
			"ensure the engine installation includes the mysql/mariadb client binary",
			nil,
		)
	}

	sanOpts := loader.DefaultSanitizeOptions(inst.Database)
	sanOpts.StripDefiner = opts.StripDefiner

	req := loader.ClientLoadRequest{
		ClientBinary:       clientBin,
		EngineFamily:       inst.Engine,
		Host:               firstNonEmpty(rt.Host, "127.0.0.1"),
		Port:               rt.Port,
		Socket:             rt.Socket,
		User:               firstNonEmpty(creds.RWUser, "pm_rw"),
		Password:           creds.RWPassword,
		Database:           inst.Database,
		TmpDir:             m.Layout.TmpDir(inst.ID),
		LogFilePath:        m.Layout.LoadLogPath(inst.ID),
		DumpPath:           opts.FromDump,
		Stdin:              opts.Stdin,
		AllowStdin:         opts.AllowStdin || opts.NoScan,
		SanitizeOptions:    sanOpts,
		MariaDBSandboxFlag: inst.Engine == "mariadb" && mariadbSupportsSandboxFlag(inst.Version),
	}
	_, err := m.Loader.Load(ctx, req)
	return err
}

func (m *Manager) rollbackNewInstance(inst sandbox.Instance, activePort int) {
	cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	instDir := m.Layout.InstanceDir(inst.ID)

	if _, statErr := os.Stat(instDir); statErr == nil {
		ilock, err := flock.Acquire(cleanCtx, m.Layout.InstanceLockPath(inst.ID))
		if err == nil {
			_ = ilock.WriteHolderInfo(os.Getpid())
			if activePort == 0 {
				if rt, rerr := sandbox.ReadRuntimeState(m.Layout.RuntimeJSONPath(inst.ID)); rerr == nil && rt.Port > 0 {
					activePort = rt.Port
				}
			}
			if m.Supervisor != nil {
				_ = m.Supervisor.Stop(cleanCtx, inst, supervisor.StopOpts{Fast: true, Force: true})
			}
			_ = removeInstanceDirSafely(instDir, ilock)
		} else {
			if activePort == 0 {
				if rt, rerr := sandbox.ReadRuntimeState(m.Layout.RuntimeJSONPath(inst.ID)); rerr == nil && rt.Port > 0 {
					activePort = rt.Port
				}
			}
			_ = chmodEmptyDirWritable(m.Layout.EmptyDir(inst.ID))
			_ = sandbox.RemoveAllWithRetry(instDir)
		}
	}

	// Strictly AFTER Tier 2 instance.lock is released: clean up port & names.json.
	if activePort > 0 && m.Supervisor != nil {
		_ = m.Supervisor.ReleasePort(cleanCtx, activePort, inst.ID)
	}
	if !inst.Ephemeral && inst.Name != "" {
		_ = m.removeNameMappingTier1(cleanCtx, inst.Name, inst.ID)
	}
}

func (m *Manager) updateProvenanceUnderLock(ctx context.Context, id string, prov sandbox.Provenance, dst *sandbox.Instance) error {
	ilock, err := flock.Acquire(ctx, m.Layout.InstanceLockPath(id))
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "acquire instance lock to update provenance", err)
	}
	defer func() { _ = ilock.Release() }()
	_ = ilock.WriteHolderInfo(os.Getpid())

	inst, err := sandbox.ReadInstance(m.Layout.InstanceJSONPath(id))
	if err != nil {
		return err
	}
	inst.Provenance = prov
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
			"--all cannot be combined with an explicit instance name",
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
		var firstErr error
		for _, n := range names {
			inst, exists, lerr := m.lookupNamedInstance(ctx, n, false)
			if lerr != nil {
				if firstErr == nil {
					firstErr = lerr
				}
				continue
			}
			if !exists {
				continue
			}
			stopped, removed, derr := m.downInstance(ctx, inst, opts)
			if derr != nil {
				if firstErr == nil {
					firstErr = derr
				}
				continue
			}
			if stopped {
				res.Stopped = append(res.Stopped, n)
			}
			if removed {
				res.Removed = append(res.Removed, n)
			}
		}
		return res, firstErr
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
		return DownResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", name), nil)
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
	ilock, refreshed, err := acquireExistingInstanceLock(ctx, m.Layout, inst.ID, inst.Name)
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
			return false, false, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", inst.Name), err)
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
			Fast:    !opts.SlowQuiesce,
			Force:   opts.Force,
			Timeout: opts.Timeout,
		}); err != nil {
			return false, false, err
		}
		stopped = true
	}

	if opts.Remove {
		lockReleased = true
		if err := removeInstanceDirSafely(instDir, ilock); err != nil {
			return stopped, false, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("remove sandbox %q", inst.Name), err)
		}
		removed = true
	} else {
		lockReleased = true
		if err := ilock.Release(); err != nil {
			return stopped, false, sandbox.NewExitError(sandbox.ExitRuntime, "release instance lock", err)
		}
	}

	// Strictly AFTER releasing Tier 2 instance.lock: free port and (if --rm)
	// remove name mapping under Tier 1 global.lock.
	if priorPort > 0 {
		_ = m.Supervisor.ReleasePort(ctx, priorPort, inst.ID)
	}
	if removed {
		if err := m.removeNameMappingTier1(ctx, inst.Name, inst.ID); err != nil {
			return stopped, removed, err
		}
	}
	return stopped, removed, nil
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
		return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", name), nil)
	}
	if _, err := os.Stat(m.Layout.InstanceJSONPath(id)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", name), nil)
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
		inst, err := sandbox.ReadInstance(m.Layout.InstanceJSONPath(id))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		rt, err := m.Supervisor.Status(ctx, inst)
		if err != nil {
			return nil, err
		}
		var snapCount int
		if m.Snapshotter != nil {
			snaps, serr := m.Snapshotter.List(m.Layout.InstanceDir(id))
			if serr != nil {
				return nil, serr
			}
			snapCount = len(snaps)
		}
		out = append(out, InstanceSummary{
			Instance:      inst,
			RuntimeState:  rt,
			SnapshotCount: snapCount,
		})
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

	inst, exists, err := m.lookupNamedInstance(ctx, name, false)
	if err != nil {
		return InstanceDetail{}, err
	}
	if !exists {
		return InstanceDetail{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", name), nil)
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
			return InstanceDetail{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", name), err)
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

	var dsnRW, dsnRO string
	portNum := effectivePort(inst, rt)
	if portNum > 0 {
		if creds, cerr := sandbox.ReadCredentials(m.Layout.CredentialsPath(inst.ID)); cerr == nil {
			if driver, derr := m.driverFor(inst.Engine); derr == nil {
				host := firstNonEmpty(rt.Host, "127.0.0.1")
				dsnRW, _ = driver.FormatDSN(inst, host, portNum, creds, sandbox.RoleRW, "uri", false)
				dsnRO, _ = driver.FormatDSN(inst, host, portNum, creds, sandbox.RoleRO, "uri", false)
			}
		}
	}

	return InstanceDetail{
		Instance:        inst,
		RuntimeState:    rt,
		Snapshots:       snaps,
		DSNRedacted:     dsnRW,
		DSNRORedacted:   dsnRO,
		CredentialsFile: m.Layout.CredentialsPath(inst.ID),
		CoWBackend:      m.cowBackendName(m.Layout.DataDir(inst.ID)),
	}, nil
}

// DSN formats a connection string for name and role via engine.Driver.FormatDSN,
// redacting passwords by default unless opts.WithPassword is true.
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

	inst, exists, err := m.lookupNamedInstance(ctx, opts.Name, false)
	if err != nil {
		return DSNResult{}, err
	}
	if !exists {
		return DSNResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", opts.Name), nil)
	}

	rt, err := m.Supervisor.Status(ctx, inst)
	if err != nil {
		return DSNResult{}, err
	}
	portNum := effectivePort(inst, rt)
	if portNum <= 0 {
		return DSNResult{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("sandbox %q does not have an assigned port", inst.Name),
			"start the sandbox with 'up' first",
			nil,
		)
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
	formatted, err := driver.FormatDSN(inst, host, portNum, creds, role, format, opts.WithPassword)
	if err != nil {
		return DSNResult{}, err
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

// MarkModified downgrades clean/verified provenance ("prodmask-masked",
// "scanned-clean", "empty") to "modified" whenever a write-capable role (rw or
// admin) operates on the sandbox. RoleRO is strictly read-only and preserves
// existing provenance.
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
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", name), nil)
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
			return sandbox.NewExitErrorWithHint(
				sandbox.ExitRuntime,
				fmt.Sprintf("sandbox %q is not running (state: %s)", current.Name, rt.State),
				"start the sandbox with 'up' first",
				nil,
			)
		}
	}

	if role == sandbox.RoleRO {
		return nil
	}
	switch current.Provenance {
	case sandbox.ProvenanceProdMaskMasked, sandbox.ProvenanceScannedClean, sandbox.ProvenanceEmpty:
		current.Provenance = sandbox.ProvenanceModified
		current.UpdatedAt = m.now()
		return sandbox.WriteInstance(m.Layout.InstanceJSONPath(instID), current)
	default:
		return nil
	}
}

// BuildExecEnv returns child environment KEY=VALUE entries for connecting to a
// running sandbox. DATABASE_URL is included ONLY when exportDatabaseURL is true.
// Write-capable roles (rw, admin) downgrade clean provenance to modified via
// markModifiedByID on the exact resolved instance ID.
func (m *Manager) BuildExecEnv(ctx context.Context, name string, role sandbox.Role, exportDatabaseURL bool) ([]string, error) {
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

	inst, exists, err := m.lookupNamedInstance(ctx, name, false)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", name), nil)
	}

	rt, err := m.Supervisor.Status(ctx, inst)
	if err != nil {
		return nil, err
	}
	if rt.State != sandbox.StateRunning {
		return nil, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("sandbox %q is not running (state: %s)", inst.Name, rt.State),
			"start the sandbox with 'up' first",
			nil,
		)
	}

	creds, err := sandbox.ReadCredentials(m.Layout.CredentialsPath(inst.ID))
	if err != nil {
		return nil, err
	}

	env, err := m.buildExecEnvForState(inst, rt, creds, role, exportDatabaseURL)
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
	exportDatabaseURL bool,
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
		"DBBOX_DSN=" + uriDSN,
		"DBBOX_PASSWORD=" + pass,
		"PRODMASK_DSN=" + uriDSN,
		"PRODMASK_PASSWORD=" + pass,
		"MYSQL_HOST=" + host,
		"MYSQL_TCP_PORT=" + strconv.Itoa(rt.Port),
		"MYSQL_USER=" + user,
		"MYSQL_PWD=" + pass,
	}
	if dbName != "" {
		env = append(env, "MYSQL_DB="+dbName)
	}
	if exportDatabaseURL {
		env = append(env, "DATABASE_URL="+uriDSN)
	}
	return env, nil
}

// MergeChildEnv merges overrides onto baseEnv, replacing any matching keys
// (case-insensitively on Windows).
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
	for _, entry := range baseEnv {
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
		return SQLClientSpec{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", name), nil)
	}

	rt, err := m.Supervisor.Status(ctx, inst)
	if err != nil {
		return SQLClientSpec{}, err
	}
	if rt.State != sandbox.StateRunning {
		return SQLClientSpec{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("sandbox %q is not running (state: %s)", inst.Name, rt.State),
			"start the sandbox with 'up' first",
			nil,
		)
	}

	driver, err := m.driverFor(inst.Engine)
	if err != nil {
		return SQLClientSpec{}, err
	}

	clientBin, err := m.resolveClientBinary(ctx, inst, driver)
	if err != nil {
		return SQLClientSpec{}, err
	}

	creds, err := sandbox.ReadCredentials(m.Layout.CredentialsPath(inst.ID))
	if err != nil {
		return SQLClientSpec{}, err
	}

	user, pass, dbName := roleCredentials(inst, creds, role)
	host := firstNonEmpty(rt.Host, "127.0.0.1")

	if rt.Socket == "" {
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

	cnfPath, err := writeSQLDefaultsFile(m.Layout.TmpDir(inst.ID), user, pass, host, rt.Port, rt.Socket)
	if err != nil {
		return SQLClientSpec{}, err
	}
	cleanup := func() { _ = sandbox.RemoveWithRetry(cnfPath) }

	if err := m.markModifiedByID(ctx, inst.ID, inst.Name, role, true); err != nil {
		cleanup()
		return SQLClientSpec{}, err
	}

	args := []string{
		"--defaults-file=" + cnfPath, // Strictly argv[1]
		"--local-infile=0",
		"--default-character-set=utf8mb4",
		"--user=" + user,
	}
	if rt.Socket != "" {
		args = append(args, "--socket="+rt.Socket)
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
					"use --role on 'dbbox sql' instead of passing connection, credential, defaults-file, or local-infile flags",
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
					"use --role on 'dbbox sql' instead of passing -h, -P, -S, -u, -p, or -W",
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
// deletes the ephemeral instance directory on return.
func (m *Manager) RunEphemeral(ctx context.Context, opts RunOptions, onReady func(res UpResult, env []string) error) error {
	if ctx == nil {
		ctx = context.Background()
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

	id, err := m.allocateUniqueInstanceID()
	if err != nil {
		return err
	}
	name := upOpts.Name
	if name == "" {
		name = "eph-" + id
	}

	ownerID, err := sandbox.GenerateSecretHex()
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitStateIO, "generate owner ID", err)
	}
	creds, err := sandbox.GenerateCredentials()
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitStateIO, "generate sandbox credentials", err)
	}

	instDir := m.Layout.InstanceDir(id)
	if err := sandbox.EnsureOwnerOnlyDir(instDir); err != nil {
		return sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("create ephemeral instance directory %q", instDir), err)
	}
	// Unconditionally delete ephemeral <inst> dir on return.
	defer func() {
		_ = chmodEmptyDirWritable(m.Layout.EmptyDir(id))
		_ = sandbox.RemoveAllWithRetry(instDir)
	}()

	now := m.now()
	storedEngineDir := ""
	if strings.TrimSpace(firstNonEmpty(upOpts.EngineDir, upOpts.DefaultEngineDir)) != "" || prep.resolved.Source == "override" {
		storedEngineDir = prep.resolved.BaseDir
	}

	inst := sandbox.Instance{
		SchemaVersion: sandbox.StateSchemaVersion,
		ID:            id,
		Name:          name,
		ProjectDir:    resolveProjectDir(upOpts.ProjectDir),
		Engine:        prep.resolved.Spec.Family,
		Version:       prep.version,
		EngineDir:     storedEngineDir,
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
		Provenance:    sandbox.ProvenanceEmpty,
		OwnerID:       ownerID,
		Bootstrapped:  false,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	cloneStats, err := m.populateInstanceDir(ctx, inst, creds, prep.tplDataDir)
	if err != nil {
		return err
	}

	bootStart := m.now()
	return m.Supervisor.RunEphemeral(ctx, inst, func(rt sandbox.RuntimeState) error {
		bootMS := nonNegativeMS(m.now().Sub(bootStart))
		if refreshed, rerr := sandbox.ReadInstance(m.Layout.InstanceJSONPath(inst.ID)); rerr == nil {
			inst = refreshed
		}

		var loadMS int64
		if upOpts.FromDump != "" {
			loadStart := m.now()
			if err := m.loadDumpIntoInstance(ctx, inst, rt, creds, prep, upOpts); err != nil {
				return err
			}
			loadMS = nonNegativeMS(m.now().Sub(loadStart))

			prov := prep.gateResult.Provenance
			if prov == "" {
				prov = sandbox.ProvenanceUnverifiedLocal
			}
			if err := m.updateProvenanceUnderLock(ctx, inst.ID, prov, &inst); err != nil {
				return err
			}
		}

		res, err := m.buildUpResult(inst, rt, bootMS, loadMS, false, false, cloneStats.Backend, nil)
		if err != nil {
			return err
		}
		env, err := m.buildExecEnvForState(inst, rt, creds, role, opts.ExportDatabaseURL)
		if err != nil {
			return err
		}
		if onReady != nil {
			return onReady(res, env)
		}
		return nil
	})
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
		return snapshot.SaveResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", instanceName), nil)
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
		return snapshot.RestoreResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", instanceName), nil)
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
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", instanceName), nil)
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
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", instanceName), nil)
	}
	return m.Snapshotter.Remove(ctx, inst, snapName)
}

// Remove deletes a named sandbox instance and all of its snapshots. Running
// instances are refused unless force is true (in which case the daemon is
// stopped first under Tier 2 instance.lock).
func (m *Manager) Remove(ctx context.Context, name string, force bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandbox.ValidateName(name); err != nil {
		return err
	}

	inst, exists, err := m.lookupNamedInstance(ctx, name, false)
	if err != nil {
		return err
	}
	if !exists {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", name), nil)
	}

	instDir := m.Layout.InstanceDir(inst.ID)
	ilock, refreshed, err := acquireExistingInstanceLock(ctx, m.Layout, inst.ID, inst.Name)
	if err != nil {
		return err
	}
	inst = refreshed

	if err := m.reconcileIntent(instDir); err != nil {
		_ = ilock.Release()
		return err
	}
	inst, err = sandbox.ReadInstance(m.Layout.InstanceJSONPath(inst.ID))
	if err != nil {
		_ = ilock.Release()
		if errors.Is(err, os.ErrNotExist) {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", name), err)
		}
		return err
	}

	rt, err := m.Supervisor.Status(ctx, inst)
	if err != nil {
		_ = ilock.Release()
		return err
	}
	priorPort := rt.Port
	if priorPort == 0 {
		priorPort = inst.LastPort
	}

	if rt.State == sandbox.StateRunning {
		if !force {
			_ = ilock.Release()
			return sandbox.NewExitErrorWithHint(
				sandbox.ExitRuntime,
				fmt.Sprintf("cannot remove running sandbox %q", inst.Name),
				"stop it with 'down' first or pass --force",
				nil,
			)
		}
		if err := m.Supervisor.Stop(ctx, inst, supervisor.StopOpts{Fast: true, Force: true}); err != nil {
			_ = ilock.Release()
			return err
		}
	}

	if err := removeInstanceDirSafely(instDir, ilock); err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("remove sandbox directory for %q", inst.Name), err)
	}

	// Strictly AFTER releasing Tier 2 instance.lock: release port and remove
	// names.json entry under Tier 1 global.lock.
	if priorPort > 0 {
		_ = m.Supervisor.ReleasePort(ctx, priorPort, inst.ID)
	}
	return m.removeNameMappingTier1(ctx, inst.Name, inst.ID)
}

// Prune reconciles interrupted restore intents, cleans orphaned staging
// directories, removes aged stopped/crashed instances (when OlderThan > 0),
// and sweeps dangling names.json entries and dead port reservations under
// strict non-nested locking.
func (m *Manager) Prune(ctx context.Context, opts PruneOptions) (PruneResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.OlderThan < 0 {
		return PruneResult{}, sandbox.NewExitError(sandbox.ExitUsage, "prune --older-than must be non-negative", nil)
	}

	res := PruneResult{DryRun: opts.DryRun}
	cutoff := m.now().Add(-opts.OlderThan)

	type pendingPortRelease struct {
		port   int
		instID string
	}
	var portsToRelease []pendingPortRelease

	instancesRoot := filepath.Join(m.Layout.StateDir, "i")
	entries, err := os.ReadDir(instancesRoot)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return res, sandbox.NewExitError(sandbox.ExitRuntime, "list instance directories for prune", err)
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	for _, de := range entries {
		if !de.IsDir() {
			continue
		}
		id := de.Name()
		instDir := filepath.Join(instancesRoot, id)

		// Non-blocking Tier 2 lock: skip any active/locked instance immediately.
		ilock, ok, lockErr := flock.TryAcquire(m.Layout.InstanceLockPath(id))
		if lockErr != nil {
			return res, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("try-lock instance %q during prune", id), lockErr)
		}
		if !ok {
			res.SkippedLocked = append(res.SkippedLocked, id)
			continue
		}
		_ = ilock.WriteHolderInfo(os.Getpid())

		// Step 1: Reconcile restore.intent.json safely (NEVER blindly delete data.prev-*).
		intentPath := m.Layout.RestoreIntentPath(id)
		intentExists := fileExists(intentPath)
		if intentExists {
			if !opts.DryRun {
				if err := m.reconcileIntent(instDir); err != nil {
					_ = ilock.Release()
					return res, err
				}
				intentExists = fileExists(intentPath)
			}
			res.ReconciledIntents = append(res.ReconciledIntents, id)
		}

		// Step 2: Clean orphaned *.tmp-* / *.old-* / data.next-* directories ONLY
		// when no restore.intent.json exists.
		if !intentExists {
			orphans := findOrphanStagingDirs(instDir)
			for _, orphan := range orphans {
				res.CleanedOrphanDirs = append(res.CleanedOrphanDirs, orphan)
				if !opts.DryRun {
					_ = sandbox.RemoveAllWithRetry(orphan)
				}
			}
		}

		// Step 3: Detect & stop orphaned daemons (dead supervisor + live DBPID,
		// regardless of OlderThan) via Two-Tier Ownership Verification.
		inst, rerr := sandbox.ReadInstance(m.Layout.InstanceJSONPath(id))
		var (
			rt        sandbox.RuntimeState
			haveState bool
		)
		if rerr == nil && m.Supervisor != nil {
			if statusRT, serr := m.Supervisor.Status(ctx, inst); serr == nil {
				rt = statusRT
				haveState = true
				if rt.State == sandbox.StateRunning && rt.SupervisorPID > 0 && !procinfo.IsAlive(rt.SupervisorPID, rt.SupervisorStartNS) {
					res.StoppedOrphans = append(res.StoppedOrphans, firstNonEmpty(inst.Name, id))
					if !opts.DryRun {
						if stopErr := m.Supervisor.Stop(ctx, inst, supervisor.StopOpts{Fast: true}); stopErr != nil {
							_ = ilock.Release()
							return res, stopErr
						}
						if rt.Port > 0 {
							portsToRelease = append(portsToRelease, pendingPortRelease{port: rt.Port, instID: inst.ID})
						}
						if refreshedRT, rserr := m.Supervisor.Status(ctx, inst); rserr == nil {
							rt = refreshedRT
						} else {
							rt.State = sandbox.StateStopped
							rt.StoppedAt = m.now()
						}
					}
				}
			}
		}

		// Step 4: Remove stopped/crashed instances older than OlderThan.
		removedInst := false
		if opts.OlderThan > 0 {
			if rerr == nil {
				if haveState && (rt.State == sandbox.StateStopped || rt.State == sandbox.StateCrashed) {
					refTime := instanceLastActivity(inst, rt)
					if !refTime.IsZero() && !refTime.After(cutoff) {
						res.RemovedInstances = append(res.RemovedInstances, firstNonEmpty(inst.Name, inst.ID))
						if !opts.DryRun {
							if err := removeInstanceDirSafely(instDir, ilock); err != nil {
								return res, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("remove aged instance %q during prune", id), err)
							}
							removedInst = true
						}
					}
				}
			} else if errors.Is(rerr, os.ErrNotExist) {
				// Orphaned instance directory with no instance.json.
				if info, ierr := de.Info(); ierr == nil && !info.ModTime().After(cutoff) {
					res.RemovedInstances = append(res.RemovedInstances, id)
					if !opts.DryRun {
						if err := removeInstanceDirSafely(instDir, ilock); err != nil {
							return res, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("remove orphan instance directory %q during prune", id), err)
						}
						removedInst = true
					}
				}
			}
		}

		if !removedInst {
			_ = ilock.Release()
		}
	}

	// Strictly AFTER all Tier 2 locks are released: release stopped-orphan ports
	// and sweep names.json + ports.json under Tier 1 global.lock.
	for _, p := range portsToRelease {
		if m.Supervisor != nil {
			_ = m.Supervisor.ReleasePort(ctx, p.port, p.instID)
		}
	}

	glock, err := flock.Acquire(ctx, m.Layout.GlobalLockPath())
	if err != nil {
		return res, sandbox.NewExitError(sandbox.ExitRuntime, "acquire global lock for prune", err)
	}
	defer func() { _ = glock.Release() }()
	_ = glock.WriteHolderInfo(os.Getpid())

	prunedNames, err := pruneDanglingNamesSafe(m.Layout, opts.DryRun)
	if err != nil {
		return res, err
	}
	res.PrunedDanglingNames = prunedNames

	portsReg, err := sandbox.ReadPortsRegistry(m.Layout.PortsPath())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return res, err
		}
	} else {
		prunedPorts := port.PruneDeadReservations(&portsReg)
		res.PrunedPortCount = prunedPorts
		if !opts.DryRun && prunedPorts > 0 {
			if err := sandbox.WritePortsRegistry(m.Layout.PortsPath(), portsReg); err != nil {
				return res, err
			}
		}
	}

	return res, nil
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
func (m *Manager) EngineVerify() ([]engine.InstalledEngine, error) {
	return m.EngineManager.VerifyCached()
}

// EngineVerifySpec validates cached engine installations matching specStr (or
// all cached installations when specStr is empty), ignoring unrelated cached
// engine families/versions.
func (m *Manager) EngineVerifySpec(ctx context.Context, specStr string) ([]engine.InstalledEngine, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(specStr) == "" {
		return m.EngineManager.VerifyCached()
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
		)
	}

	var failures []string
	concreteMgr, isConcrete := m.EngineManager.(*engine.Manager)
	for _, item := range matched {
		if !item.Verified {
			failures = append(failures, fmt.Sprintf("%s: missing or invalid .verified sentinel", item.Key))
			continue
		}
		if isConcrete && concreteMgr != nil {
			if !hasCachedServerBinary(item.BaseDir, item.Family, item.OS) {
				failures = append(failures, fmt.Sprintf("%s: server binary missing", item.Key))
				continue
			}
			if item.OS == runtime.GOOS && item.Arch == runtime.GOARCH {
				cp := *concreteMgr
				cp.Offline = true
				if _, rerr := cp.Resolve(ctx, sandbox.EngineSpec{Family: item.Family, Version: item.Version}, item.BaseDir); rerr != nil {
					failures = append(failures, fmt.Sprintf("%s: %v", item.Key, rerr))
					continue
				}
			}
		}
	}
	if len(failures) > 0 {
		return matched, sandbox.NewExitError(
			sandbox.ExitIntegrity,
			fmt.Sprintf("cached engine verification failed for %s: %s", spec.String(), strings.Join(failures, "; ")),
			nil,
		)
	}
	return matched, nil
}

// EngineRemove removes cached engine installations matching specStr, optionally
// pruning matching golden datadir templates.
func (m *Manager) EngineRemove(specStr string, pruneTemplates bool) error {
	spec, err := sandbox.ValidateEngineSpec(specStr)
	if err != nil {
		return err
	}
	return m.EngineManager.RemoveCached(spec, pruneTemplates)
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
	if _, isConcrete := m.EngineManager.(*engine.Manager); isConcrete {
		if sysDir, ok := driver.DetectSystemInstall(sandbox.EngineSpec{
			Family:  inst.Engine,
			Version: inst.Version,
		}); ok {
			if bin, ok := driver.ClientBinary(sysDir); ok {
				return bin, nil
			}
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
			fmt.Sprintf("available host RAM %d MiB is below --min-free-ram=%d MiB", availMB, minFreeMB),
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
	attached, recreated bool,
	cowBackend string,
	extraWarnings []string,
) (UpResult, error) {
	credsPath := m.Layout.CredentialsPath(inst.ID)
	creds, err := sandbox.ReadCredentials(credsPath)
	if err != nil {
		return UpResult{}, err
	}
	driver, err := m.driverFor(inst.Engine)
	if err != nil {
		return UpResult{}, err
	}
	host := firstNonEmpty(rt.Host, "127.0.0.1")
	portNum := effectivePort(inst, rt)

	var dsnRW, dsnRO string
	if portNum > 0 {
		dsnRW, err = driver.FormatDSN(inst, host, portNum, creds, sandbox.RoleRW, "uri", false)
		if err != nil {
			return UpResult{}, err
		}
		dsnRO, err = driver.FormatDSN(inst, host, portNum, creds, sandbox.RoleRO, "uri", false)
		if err != nil {
			return UpResult{}, err
		}
	}

	if cowBackend == "" {
		cowBackend = m.cowBackendName(m.Layout.DataDir(inst.ID))
	}

	var warnings []string
	if w := sandbox.CheckWindowsPathLength(m.Layout.InstanceDir(inst.ID)); w != "" {
		warnings = append(warnings, w)
	}
	if strings.TrimSpace(rt.PortFallbackWarning) != "" {
		warnings = append(warnings, rt.PortFallbackWarning)
	}
	warnings = append(warnings, extraWarnings...)

	return UpResult{
		Instance:        inst,
		RuntimeState:    rt,
		DSNRedacted:     dsnRW,
		DSNRORedacted:   dsnRO,
		CredentialsFile: credsPath,
		CoWBackend:      cowBackend,
		BootMS:          bootMS,
		LoadMS:          loadMS,
		Attached:        attached,
		Recreated:       recreated,
		Warnings:        warnings,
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

	inst, err := sandbox.ReadInstance(m.Layout.InstanceJSONPath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Never prune an in-flight creation whose Tier 2 lock is actively held.
			if pruneIfDangling && !isInstanceLocked(m.Layout, id) {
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

var errInstanceRemovedConcurrently = errors.New("instance removed concurrently")

// acquireExistingInstanceLock verifies instance.json exists BEFORE calling
// flock.Acquire (preventing ghost directory resurrection), acquires Tier 2
// instance.lock, and confirms instance.json still exists under the lock.
func acquireExistingInstanceLock(ctx context.Context, layout sandbox.Layout, id, name string) (*flock.FileLock, sandbox.Instance, error) {
	if !isValidInstanceID(id) {
		return nil, sandbox.Instance{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", name), errInstanceRemovedConcurrently)
	}
	instJSON := layout.InstanceJSONPath(id)
	if _, err := os.Stat(instJSON); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, sandbox.Instance{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", name), errInstanceRemovedConcurrently)
		}
		return nil, sandbox.Instance{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("inspect sandbox %q metadata", name), err)
	}

	ilock, err := flock.Acquire(ctx, layout.InstanceLockPath(id))
	if err != nil {
		return nil, sandbox.Instance{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("acquire instance lock for %q", name), err)
	}
	_ = ilock.WriteHolderInfo(os.Getpid())

	inst, err := sandbox.ReadInstance(instJSON)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cleanupGhostInstanceDir(layout.InstanceDir(id), ilock)
			return nil, sandbox.Instance{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unknown sandbox instance %q", name), errInstanceRemovedConcurrently)
		}
		_ = ilock.Release()
		return nil, sandbox.Instance{}, err
	}
	return ilock, inst, nil
}

// cleanupGhostInstanceDir releases ilock and deletes instDir if acquiring
// instance.lock recreated an otherwise empty directory after a concurrent rm.
func cleanupGhostInstanceDir(instDir string, ilock *flock.FileLock) {
	entries, err := os.ReadDir(instDir)
	onlyLock := err == nil
	for _, de := range entries {
		if de.Name() != "instance.lock" {
			onlyLock = false
			break
		}
	}
	_ = ilock.Release()
	if onlyLock {
		_ = sandbox.RemoveAllWithRetry(instDir)
	}
}

// isInstanceLocked reports whether id has an existing instance directory whose
// Tier 2 instance.lock is currently held. Safe to call while holding Tier 1
// global.lock (strictly Tier 1 -> Tier 2); never recreates a missing directory.
func isInstanceLocked(layout sandbox.Layout, id string) bool {
	if !isValidInstanceID(id) {
		return false
	}
	if fi, err := os.Stat(layout.InstanceDir(id)); err != nil || !fi.IsDir() {
		return false
	}
	lock, ok, err := flock.TryAcquire(layout.InstanceLockPath(id))
	if err != nil {
		return true
	}
	if !ok {
		return true
	}
	_ = lock.Release()
	return false
}

func (m *Manager) removeNameMappingTier1(ctx context.Context, name, expectedID string) error {
	glock, err := flock.Acquire(ctx, m.Layout.GlobalLockPath())
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "acquire global lock to update names.json", err)
	}
	defer func() { _ = glock.Release() }()
	_ = glock.WriteHolderInfo(os.Getpid())

	reg, err := readOrInitNamesRegistry(m.Layout.NamesPath())
	if err != nil {
		return err
	}
	cur, ok := reg.Names[name]
	if !ok {
		return nil
	}
	if expectedID != "" && cur != expectedID {
		return nil
	}
	delete(reg.Names, name)
	return sandbox.WriteNamesRegistry(m.Layout.NamesPath(), reg)
}

func (m *Manager) allocateUniqueInstanceID() (string, error) {
	for i := 0; i < 32; i++ {
		id, err := sandbox.GenerateID()
		if err != nil {
			return "", sandbox.NewExitError(sandbox.ExitStateIO, "generate instance ID", err)
		}
		if _, err := os.Lstat(m.Layout.InstanceDir(id)); errors.Is(err, os.ErrNotExist) {
			return id, nil
		}
	}
	return "", sandbox.NewExitError(sandbox.ExitRuntime, "failed to allocate unique instance ID", nil)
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

// removeInstanceDirSafely removes instance.json and all contents of instDir
// while holding ilock, releases ilock (closing the Windows lockfile handle),
// and then removes the empty instDir cleanly.
func removeInstanceDirSafely(instDir string, ilock *flock.FileLock) error {
	_ = sandbox.RemoveWithRetry(filepath.Join(instDir, "instance.json"))
	_ = chmodEmptyDirWritable(filepath.Join(instDir, "empty"))

	entries, err := os.ReadDir(instDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = ilock.Release()
		return err
	}
	var firstErr error
	for _, de := range entries {
		if de.Name() == "instance.lock" {
			continue
		}
		if rmErr := sandbox.RemoveAllWithRetry(filepath.Join(instDir, de.Name())); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = rmErr
			}
		}
	}

	// Release lock handle BEFORE removing instance.lock and instDir (required on Windows).
	_ = ilock.Release()

	if rmErr := sandbox.RemoveAllWithRetry(instDir); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		if firstErr == nil {
			firstErr = rmErr
		}
	}
	return firstErr
}

func chmodEmptyDirWritable(emptyDir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if _, err := os.Lstat(emptyDir); err == nil {
		return os.Chmod(emptyDir, 0o700)
	}
	return nil
}

func checkImmutableFlagConflicts(existing sandbox.Instance, opts UpOptions) error {
	const hint = "pass --recreate to rebuild this sandbox with new settings"
	if strings.TrimSpace(opts.FromDump) != "" {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("cannot apply --from to existing sandbox %q without --recreate", existing.Name),
			hint,
			nil,
		)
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
		if reqSpec.Family != existing.Engine || !engineVersionCompatible(existing.Version, reqSpec.Version) {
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
	if requestedVersion == "" || existingVersion == requestedVersion {
		return true
	}
	parts := strings.Split(requestedVersion, ".")
	if len(parts) == 2 {
		return strings.HasPrefix(existingVersion, requestedVersion+".")
	}
	return false
}

func applyMutableUpFlags(inst *sandbox.Instance, opts UpOptions, now time.Time) {
	if strings.TrimSpace(opts.RAM) != "" {
		inst.RAM = opts.RAM
	}
	if opts.CPUs > 0 {
		inst.CPUs = opts.CPUs
	}
	if opts.Port > 0 {
		inst.PinnedPort = opts.Port
	}
	if strings.TrimSpace(opts.SQLMode) != "" {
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
	if opts.MinFreeRAMMB > 0 {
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
		return firstNonEmpty(creds.ROUser, "pm_ro"), creds.ROPassword, inst.Database
	case sandbox.RoleAdmin:
		return firstNonEmpty(creds.AdminUser, "pm_admin"), creds.AdminPassword, ""
	default:
		return firstNonEmpty(creds.RWUser, "pm_rw"), creds.RWPassword, inst.Database
	}
}

func effectivePort(inst sandbox.Instance, rt sandbox.RuntimeState) int {
	if rt.Port > 0 {
		return rt.Port
	}
	if inst.LastPort > 0 {
		return inst.LastPort
	}
	return inst.PinnedPort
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

func findOrphanStagingDirs(instDir string) []string {
	var orphans []string

	if entries, err := os.ReadDir(instDir); err == nil {
		for _, de := range entries {
			if !de.IsDir() {
				continue
			}
			name := de.Name()
			if strings.HasPrefix(name, "data.next-") || strings.Contains(name, ".tmp-") {
				orphans = append(orphans, filepath.Join(instDir, name))
			}
		}
	}

	snapsDir := filepath.Join(instDir, "snapshots")
	if entries, err := os.ReadDir(snapsDir); err == nil {
		for _, de := range entries {
			if !de.IsDir() {
				continue
			}
			name := de.Name()
			if strings.Contains(name, ".tmp-") || strings.Contains(name, ".old-") {
				orphans = append(orphans, filepath.Join(snapsDir, name))
			}
		}
	}

	sort.Strings(orphans)
	return orphans
}

// pruneDanglingNamesSafe inspects names.json under Tier 1 global.lock and
// identifies (and when !dryRun, removes) entries whose instance.json is absent,
// skipping any ID whose Tier 2 instance.lock is actively held (in-flight Up).
func pruneDanglingNamesSafe(layout sandbox.Layout, dryRun bool) ([]string, error) {
	reg, err := sandbox.ReadNamesRegistry(layout.NamesPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var dangling []string
	for name, id := range reg.Names {
		if !isValidInstanceID(id) {
			dangling = append(dangling, name)
			continue
		}
		if _, err := os.Stat(layout.InstanceJSONPath(id)); errors.Is(err, os.ErrNotExist) {
			if isInstanceLocked(layout, id) {
				continue
			}
			dangling = append(dangling, name)
		} else if err != nil {
			return nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("check instance metadata for %q (%s)", name, id), err)
		}
	}
	sort.Strings(dangling)
	if !dryRun && len(dangling) > 0 {
		for _, name := range dangling {
			delete(reg.Names, name)
		}
		if err := sandbox.WriteNamesRegistry(layout.NamesPath(), reg); err != nil {
			return nil, err
		}
	}
	return dangling, nil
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

func instanceLastActivity(inst sandbox.Instance, rt sandbox.RuntimeState) time.Time {
	var latest time.Time
	for _, ts := range []time.Time{rt.StoppedAt, rt.StartedAt, inst.UpdatedAt, inst.CreatedAt} {
		if !ts.IsZero() && (latest.IsZero() || ts.After(latest)) {
			latest = ts
		}
	}
	return latest
}

func hasCachedServerBinary(baseDir, family, goos string) bool {
	var names []string
	switch family {
	case "mariadb":
		if goos == "windows" {
			names = []string{"mariadbd.exe", "mysqld.exe"}
		} else {
			names = []string{"mariadbd", "mysqld"}
		}
	default:
		if goos == "windows" {
			names = []string{"mysqld.exe"}
		} else {
			names = []string{"mysqld"}
		}
	}
	for _, sub := range []string{"bin", "sbin", "libexec", ""} {
		for _, name := range names {
			p := filepath.Join(baseDir, name)
			if sub != "" {
				p = filepath.Join(baseDir, sub, name)
			}
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return true
			}
		}
	}
	return false
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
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
