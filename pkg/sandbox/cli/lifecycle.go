package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/manager"
)

// --- Shared up/run flag binder ---

type upFlagValues struct {
	name          string
	engine        string
	engineDir     string
	from          string
	evidence      string
	db            string
	port          int
	ram           string
	cpus          int
	minFreeRAM    int
	sqlMode       string
	timezone      string
	lctn          optionalIntFlag
	bootTimeout   string
	ttl           string
	idleTTL       string
	ephemeral     bool
	recreate      bool
	force         bool
	snapAfterLoad string
	allowUnmasked bool
	noScan        bool
	stripDefiner  bool
	keepOnError   bool
	offline       bool
}

func bindUpFlags(fs *flag.FlagSet, f *upFlagValues, includeEphemeral bool) {
	fs.StringVar(&f.name, "name", "", "sandbox instance name (default: current directory basename)")
	fs.StringVar(&f.engine, "engine", "", "engine specification (default: mysql@8.4)")
	fs.StringVar(&f.engineDir, "engine-dir", "", "air-gapped or custom engine basedir override")
	fs.StringVar(&f.from, "from", "", "load initial SQL dump (.sql, .sql.gz, or '-' with --no-scan)")
	fs.StringVar(&f.evidence, "evidence", "", "evidence file proving --from dump provenance")
	fs.StringVar(&f.db, "db", "", "initial application database name (default: app)")
	fs.IntVar(&f.port, "port", 0, "bind port on 127.0.0.1 (0 = auto-assign from 23100-23999)")
	fs.StringVar(&f.ram, "ram", "", "InnoDB buffer pool size (default: 64M)")
	fs.IntVar(&f.cpus, "cpus", 0, "CPU affinity limit intersected with inherited mask (0 = inherit)")
	fs.IntVar(&f.minFreeRAM, "min-free-ram", 0, "pre-boot host free-RAM guardrail in MiB (0 = disabled)")
	fs.StringVar(&f.sqlMode, "sql-mode", "", "override server sql_mode")
	fs.StringVar(&f.timezone, "timezone", "", "SYSTEM or numeric UTC offset -13:59..+14:00 (default: +00:00)")
	fs.Var(&f.lctn, "lower-case-table-names", "init-only lower_case_table_names (0, 1, or 2)")
	fs.StringVar(&f.bootTimeout, "boot-timeout", "", "max wait for daemon readiness (default: 45s)")
	fs.StringVar(&f.ttl, "ttl", "", "wall-clock auto-shutdown lifetime (default: 0s)")
	fs.StringVar(&f.idleTTL, "idle-ttl", "", "inactivity auto-shutdown duration (default: 0s)")
	if includeEphemeral {
		fs.BoolVar(&f.ephemeral, "ephemeral", false, "foreground mode: tear down and remove on exit/signal")
	}
	fs.BoolVar(&f.recreate, "recreate", false, "stop and rebuild an existing sandbox cleanly")
	fs.BoolVar(&f.force, "force", false, "allow --recreate to wipe existing snapshots")
	fs.StringVar(&f.snapAfterLoad, "snap-after-load", "", "auto-save a CoW snapshot immediately after --from load")
	fs.BoolVar(&f.allowUnmasked, "allow-unmasked", false, "allow loading dumps flagged by pre-flight privacy gate")
	fs.BoolVar(&f.noScan, "no-scan", false, "skip pre-flight dump scan (required for --from -)")
	fs.BoolVar(&f.stripDefiner, "strip-definer", true, "strip DEFINER clauses and rewrite SQL SECURITY INVOKER")
	fs.BoolVar(&f.keepOnError, "keep-on-error", false, "retain newly created sandbox if --from load fails")
	fs.BoolVar(&f.offline, "offline", false, "disable network engine downloads")
}

func (f *upFlagValues) toUpOptions(parsed parsedArgs, cfg Config) manager.UpOptions {
	projectDir := ""
	if wd, err := cfg.Getwd(); err == nil {
		projectDir = wd
	}

	var explicitEngine, defaultEngine string
	if parsed.visited["engine"] {
		explicitEngine = f.engine
	} else {
		defaultEngine = firstNonEmpty(cfg.Getenv("DBBOX_ENGINE"), cfg.Getenv("PRODMASK_SANDBOX_ENGINE"))
	}

	var explicitEngineDir, defaultEngineDir string
	if parsed.visited["engine-dir"] {
		explicitEngineDir = f.engineDir
	} else {
		defaultEngineDir = firstNonEmpty(cfg.Getenv("DBBOX_ENGINE_DIR"), cfg.Getenv("PRODMASK_SANDBOX_ENGINE_DIR"))
	}

	offline := f.offline
	if !parsed.visited["offline"] {
		offline = isTruthy(cfg.Getenv("DBBOX_OFFLINE")) || isTruthy(cfg.Getenv("PRODMASK_SANDBOX_OFFLINE"))
	}

	return manager.UpOptions{
		Name:             f.name,
		ProjectDir:       projectDir,
		Engine:           explicitEngine,
		EngineDir:        explicitEngineDir,
		DefaultEngine:    defaultEngine,
		DefaultEngineDir: defaultEngineDir,
		FromDump:         f.from,
		EvidencePath:     f.evidence,
		Database:         f.db,
		Port:             f.port,
		RAM:              f.ram,
		CPUs:             f.cpus,
		MinFreeRAMMB:     f.minFreeRAM,
		SQLMode:          f.sqlMode,
		Timezone:         f.timezone,
		LCTN:             f.lctn.Ptr(),
		BootTimeout:      f.bootTimeout,
		TTL:              f.ttl,
		IdleTTL:          f.idleTTL,
		Ephemeral:        f.ephemeral,
		Recreate:         f.recreate,
		Force:            f.force,
		SnapAfterLoad:    f.snapAfterLoad,
		AllowUnmasked:    f.allowUnmasked,
		NoScan:           f.noScan,
		StripDefiner:     f.stripDefiner,
		KeepOnError:      f.keepOnError,
		Offline:          offline,
		AllowStdin:       f.from == "-" && f.noScan,
		Stdin:            cfg.Stdin,
	}
}

// --- Schema v1 JSON Views (zero plaintext passwords, zero owner_id) ---

type upJSONOutput struct {
	SchemaVersion int            `json:"schema_version"`
	Instance      upInstanceJSON `json:"instance"`
	Warnings      []string       `json:"warnings,omitempty"`
}

type upInstanceJSON struct {
	Name            string                `json:"name"`
	ID              string                `json:"id"`
	Engine          string                `json:"engine"`
	Version         string                `json:"version"`
	State           sandbox.InstanceState `json:"state"`
	Host            string                `json:"host"`
	Port            int                   `json:"port"`
	Socket          string                `json:"socket"`
	Database        string                `json:"database"`
	PID             int                   `json:"pid"`
	SupervisorPID   int                   `json:"supervisor_pid"`
	DataDir         string                `json:"datadir"`
	Provenance      sandbox.Provenance    `json:"provenance"`
	CoWBackend      string                `json:"cow_backend"`
	DSNRedacted     string                `json:"dsn_redacted"`
	DSNRORedacted   string                `json:"dsn_ro_redacted"`
	CredentialsFile string                `json:"credentials_file"`
	BootMS          int64                 `json:"boot_ms"`
	LoadMS          int64                 `json:"load_ms"`
	CreatedAt       time.Time             `json:"created_at"`
}

func buildUpJSON(mgr *manager.Manager, res manager.UpResult) upJSONOutput {
	host := firstNonEmpty(res.RuntimeState.Host, "127.0.0.1")
	dataDir := res.RuntimeState.DataDir
	if dataDir == "" && mgr != nil {
		dataDir = mgr.Layout.DataDir(res.Instance.ID)
	}
	portNum := res.RuntimeState.Port
	if portNum == 0 {
		portNum = res.Instance.LastPort
	}
	state := res.RuntimeState.State
	if state == "" {
		state = sandbox.StateRunning
	}
	return upJSONOutput{
		SchemaVersion: sandbox.StateSchemaVersion,
		Instance: upInstanceJSON{
			Name:            res.Instance.Name,
			ID:              res.Instance.ID,
			Engine:          res.Instance.Engine,
			Version:         res.Instance.Version,
			State:           state,
			Host:            host,
			Port:            portNum,
			Socket:          res.RuntimeState.Socket,
			Database:        res.Instance.Database,
			PID:             res.RuntimeState.DBPID,
			SupervisorPID:   res.RuntimeState.SupervisorPID,
			DataDir:         dataDir,
			Provenance:      res.Instance.Provenance,
			CoWBackend:      res.CoWBackend,
			DSNRedacted:     res.DSNRedacted,
			DSNRORedacted:   res.DSNRORedacted,
			CredentialsFile: res.CredentialsFile,
			BootMS:          res.BootMS,
			LoadMS:          res.LoadMS,
			CreatedAt:       res.Instance.CreatedAt.UTC(),
		},
		Warnings: res.Warnings,
	}
}

func writeUpOutput(cfg Config, mgr *manager.Manager, res manager.UpResult, jsonOut bool, ephemeral bool) error {
	if jsonOut {
		return writeJSON(cfg.Stdout, buildUpJSON(mgr, res))
	}

	for _, w := range res.Warnings {
		if strings.TrimSpace(w) != "" {
			fmt.Fprintf(cfg.Stderr, "warning: %s\n", w)
		}
	}

	host := firstNonEmpty(res.RuntimeState.Host, "127.0.0.1")
	portNum := res.RuntimeState.Port
	if portNum == 0 {
		portNum = res.Instance.LastPort
	}

	verb := "Started"
	if res.Attached {
		verb = "Attached to"
	} else if res.Recreated {
		verb = "Recreated"
	} else if ephemeral {
		verb = "Started ephemeral"
	}

	fmt.Fprintf(cfg.Stdout, "%s sandbox %s (%s@%s)\n", verb, res.Instance.Name, res.Instance.Engine, res.Instance.Version)
	fmt.Fprintf(cfg.Stdout, "  ID:          %s\n", res.Instance.ID)
	fmt.Fprintf(cfg.Stdout, "  State:       %s\n", res.RuntimeState.State)
	fmt.Fprintf(cfg.Stdout, "  Endpoint:    %s:%d\n", host, portNum)
	if res.RuntimeState.Socket != "" {
		fmt.Fprintf(cfg.Stdout, "  Socket:      %s\n", res.RuntimeState.Socket)
	}
	fmt.Fprintf(cfg.Stdout, "  Database:    %s\n", res.Instance.Database)
	fmt.Fprintf(cfg.Stdout, "  Provenance:  %s\n", res.Instance.Provenance)
	if res.CoWBackend != "" {
		fmt.Fprintf(cfg.Stdout, "  CoW Backend: %s\n", res.CoWBackend)
	}
	if res.DSNRedacted != "" {
		fmt.Fprintf(cfg.Stdout, "  DSN (rw):    %s\n", res.DSNRedacted)
	}
	if res.DSNRORedacted != "" {
		fmt.Fprintf(cfg.Stdout, "  DSN (ro):    %s\n", res.DSNRORedacted)
	}
	if res.CredentialsFile != "" {
		if ephemeral {
			fmt.Fprintf(cfg.Stdout, "  Credentials: %s (owner-only)\n", res.CredentialsFile)
		} else {
			fmt.Fprintf(cfg.Stdout, "  Credentials: %s (owner-only; use '%s dsn %s --with-password' or '%s exec %s -- <cmd>')\n",
				res.CredentialsFile, cfg.cmdName(), res.Instance.Name, cfg.cmdName(), res.Instance.Name)
		}
	}
	if res.BootMS > 0 || res.LoadMS > 0 {
		if res.LoadMS > 0 {
			fmt.Fprintf(cfg.Stdout, "  Timing:      boot=%dms load=%dms\n", res.BootMS, res.LoadMS)
		} else {
			fmt.Fprintf(cfg.Stdout, "  Timing:      boot=%dms\n", res.BootMS)
		}
	}
	if ephemeral {
		fmt.Fprintf(cfg.Stdout, "Ephemeral sandbox active; send SIGINT/SIGTERM (Ctrl-C) to stop and remove.\n")
	}
	return nil
}

// --- up ---

func printUpUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s up [flags]

Create, start, or attach to a local MySQL or MariaDB sandbox.

Flags:
  --name <name>                    Instance name (default: CWD basename)
  --engine <spec>                  mysql@8.4 (default), mysql@8.0, mariadb@11.8, mariadb@10.11
  --engine-dir <path>              Custom or air-gapped engine basedir
  --from <file.sql[.gz]|->         Load dump on fresh create ('-' requires --no-scan)
  --evidence <file.json>           Evidence bundle verifying --from provenance
  --db <name>                      Application database name (default: app)
  --port <0|1024-65535>            Bind port on 127.0.0.1 (0 = auto in 23100-23999)
  --ram <size>                     InnoDB buffer pool size (default: 64M)
  --cpus <N>                       CPU affinity cap (default: 0 = inherit)
  --min-free-ram <MB>              Pre-boot host free-RAM guardrail (default: 0)
  --sql-mode <mode>                Override server sql_mode
  --timezone <tz>                  SYSTEM or numeric UTC offset (default: +00:00)
  --lower-case-table-names <0|1|2> Init-only table name case sensitivity
  --boot-timeout <duration>        Max boot readiness timeout (default: 45s)
  --ttl <duration>                 Wall-clock auto-shutdown lifetime (default: 0s)
  --idle-ttl <duration>            Inactivity auto-shutdown lifetime (default: 0s)
  --ephemeral                      Foreground mode: tear down and remove on exit/signal
  --recreate                       Rebuild existing sandbox (requires --force if snapshots exist)
  --force                          Allow --recreate to wipe existing snapshots
  --snap-after-load <name>         Save CoW snapshot immediately after --from load
  --allow-unmasked                 Acknowledge pre-flight dump gate warning
  --no-scan                        Skip pre-flight dump scan
  --strip-definer                  Strip DEFINER clauses during --from load (default: true)
  --keep-on-error                  Keep newly created sandbox if --from load fails
  --offline                        Disable network downloads
  --json                           Emit machine-readable JSON (schema v1)
`, cfg.cmdName())
}

func runUp(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("up")
	var f upFlagValues
	var jsonOut bool
	bindUpFlags(fs, &f, true)
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printUpUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if len(parsed.positionals) > 0 || parsed.hasDashDash {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("up does not accept positional arguments (got %q)", strings.Join(parsed.positionals, " ")),
			"use --name <name> to set the sandbox name",
			nil,
		))
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	upOpts := f.toUpOptions(parsed, cfg)
	if upOpts.Ephemeral {
		runErr := mgr.RunEphemeral(ctx, manager.RunOptions{
			UpOptions: upOpts,
			Role:      sandbox.RoleRW,
		}, func(res manager.UpResult, _ []string) error {
			if err := writeUpOutput(cfg, mgr, res, jsonOut, true); err != nil {
				return err
			}
			<-ctx.Done()
			return nil
		})
		if runErr != nil {
			return reportError(cfg, runErr)
		}
		return sandbox.ExitOK
	}

	res, err := mgr.Up(ctx, upOpts)
	if err != nil {
		return reportError(cfg, err)
	}
	if err := writeUpOutput(cfg, mgr, res, jsonOut, false); err != nil {
		return reportError(cfg, err)
	}
	return sandbox.ExitOK
}

// --- down ---

func printDownUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s down [name] [flags]

Stop a named (or CWD-inferred) sandbox, or all sandboxes with --all.

Flags:
  --all                Stop all registered sandboxes
  --rm                 Remove stopped sandbox state and snapshots
  --timeout <duration> Shutdown timeout (default: 30s)
  --force              Allow verified force-kill fallback if SQL SHUTDOWN hangs
  --slow-quiesce       Perform full slow InnoDB shutdown before exit
  --json               Emit machine-readable JSON
`, cfg.cmdName())
}

func runDown(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("down")
	var (
		all         bool
		remove      bool
		timeoutStr  string
		force       bool
		slowQuiesce bool
		jsonOut     bool
	)
	fs.BoolVar(&all, "all", false, "stop all registered sandboxes")
	fs.BoolVar(&remove, "rm", false, "remove sandbox after stopping")
	fs.StringVar(&timeoutStr, "timeout", "30s", "shutdown timeout")
	fs.BoolVar(&force, "force", false, "force-kill verified daemon if graceful shutdown fails")
	fs.BoolVar(&slowQuiesce, "slow-quiesce", false, "full slow InnoDB flush during shutdown")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printDownUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) > 1 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"down accepts at most one positional sandbox name",
			fmt.Sprintf("usage: %s down [name] [--all] [--rm]", cfg.cmdName()),
			nil,
		))
	}

	var name string
	if len(parsed.positionals) == 1 {
		name = parsed.positionals[0]
	}
	if all && name != "" {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"--all cannot be combined with an explicit sandbox name",
			"either pass --all or specify a single sandbox name",
			nil,
		))
	}

	timeout, err := time.ParseDuration(strings.TrimSpace(timeoutStr))
	if err != nil || timeout <= 0 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("invalid --timeout %q: must be a positive duration", timeoutStr),
			"use Go duration syntax such as 30s or 1m",
			err,
		))
	}

	projectDir := ""
	if wd, werr := cfg.Getwd(); werr == nil {
		projectDir = wd
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	res, err := mgr.Down(ctx, manager.DownOptions{
		Name:        name,
		ProjectDir:  projectDir,
		All:         all,
		Remove:      remove,
		Force:       force,
		SlowQuiesce: slowQuiesce,
		Timeout:     timeout,
	})
	if err != nil {
		return reportError(cfg, err)
	}

	if jsonOut {
		stopped := res.Stopped
		if stopped == nil {
			stopped = []string{}
		}
		removed := res.Removed
		if removed == nil {
			removed = []string{}
		}
		payload := struct {
			SchemaVersion int      `json:"schema_version"`
			Stopped       []string `json:"stopped"`
			Removed       []string `json:"removed"`
		}{
			SchemaVersion: sandbox.StateSchemaVersion,
			Stopped:       stopped,
			Removed:       removed,
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	if len(res.Stopped) == 0 && len(res.Removed) == 0 {
		if all {
			fmt.Fprintln(cfg.Stdout, "No running sandboxes to stop.")
		} else {
			fmt.Fprintln(cfg.Stdout, "Sandbox is already stopped.")
		}
		return sandbox.ExitOK
	}
	for _, n := range res.Stopped {
		fmt.Fprintf(cfg.Stdout, "Stopped sandbox %s\n", n)
	}
	for _, n := range res.Removed {
		fmt.Fprintf(cfg.Stdout, "Removed sandbox %s\n", n)
	}
	return sandbox.ExitOK
}

// --- ls ---

func printListUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, "Usage: %s ls [--json]\n\nList all registered sandboxes.\n", cfg.cmdName())
}

type listItemJSON struct {
	Name          string                `json:"name"`
	ID            string                `json:"id"`
	Engine        string                `json:"engine"`
	Version       string                `json:"version"`
	State         sandbox.InstanceState `json:"state"`
	Host          string                `json:"host"`
	Port          int                   `json:"port"`
	Database      string                `json:"database"`
	Provenance    sandbox.Provenance    `json:"provenance"`
	SnapshotCount int                   `json:"snapshot_count"`
	CreatedAt     time.Time             `json:"created_at"`
}

func runList(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("ls")
	var jsonOut bool
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printListUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if len(parsed.positionals) > 0 || parsed.hasDashDash {
		return reportError(cfg, sandbox.NewExitError(sandbox.ExitUsage, "ls takes no positional arguments", nil))
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	items, err := mgr.List(ctx)
	if err != nil {
		return reportError(cfg, err)
	}

	if jsonOut {
		rows := make([]listItemJSON, 0, len(items))
		for _, it := range items {
			portNum := it.RuntimeState.Port
			if portNum == 0 {
				portNum = it.Instance.LastPort
			}
			rows = append(rows, listItemJSON{
				Name:          it.Instance.Name,
				ID:            it.Instance.ID,
				Engine:        it.Instance.Engine,
				Version:       it.Instance.Version,
				State:         it.RuntimeState.State,
				Host:          firstNonEmpty(it.RuntimeState.Host, "127.0.0.1"),
				Port:          portNum,
				Database:      it.Instance.Database,
				Provenance:    it.Instance.Provenance,
				SnapshotCount: it.SnapshotCount,
				CreatedAt:     it.Instance.CreatedAt.UTC(),
			})
		}
		payload := struct {
			SchemaVersion int            `json:"schema_version"`
			Instances     []listItemJSON `json:"instances"`
		}{
			SchemaVersion: sandbox.StateSchemaVersion,
			Instances:     rows,
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	if len(items) == 0 {
		fmt.Fprintln(cfg.Stdout, "No sandboxes found.")
		return sandbox.ExitOK
	}

	tw := tabwriter.NewWriter(cfg.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tENGINE\tSTATE\tPORT\tDATABASE\tPROVENANCE\tSNAPSHOTS")
	for _, it := range items {
		portStr := "-"
		portNum := it.RuntimeState.Port
		if portNum == 0 {
			portNum = it.Instance.LastPort
		}
		if portNum > 0 {
			portStr = fmt.Sprintf("%d", portNum)
		}
		fmt.Fprintf(tw, "%s\t%s@%s\t%s\t%s\t%s\t%s\t%d\n",
			it.Instance.Name,
			it.Instance.Engine,
			it.Instance.Version,
			it.RuntimeState.State,
			portStr,
			it.Instance.Database,
			it.Instance.Provenance,
			it.SnapshotCount,
		)
	}
	_ = tw.Flush()
	return sandbox.ExitOK
}

// --- inspect ---

func printInspectUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, "Usage: %s inspect <name> [--json]\n\nInspect metadata, runtime state, and snapshots for a sandbox.\n", cfg.cmdName())
}

type inspectInstanceJSON struct {
	Name            string                `json:"name"`
	ID              string                `json:"id"`
	Engine          string                `json:"engine"`
	Version         string                `json:"version"`
	State           sandbox.InstanceState `json:"state"`
	Host            string                `json:"host"`
	Port            int                   `json:"port"`
	Socket          string                `json:"socket"`
	Database        string                `json:"database"`
	PID             int                   `json:"pid"`
	SupervisorPID   int                   `json:"supervisor_pid"`
	DataDir         string                `json:"datadir"`
	ProjectDir      string                `json:"project_dir,omitempty"`
	LCTN            int                   `json:"lower_case_table_names"`
	RAM             string                `json:"ram"`
	Timezone        string                `json:"timezone"`
	Provenance      sandbox.Provenance    `json:"provenance"`
	ActiveSnapshot  string                `json:"active_snapshot,omitempty"`
	CoWBackend      string                `json:"cow_backend"`
	DSNRedacted     string                `json:"dsn_redacted"`
	DSNRORedacted   string                `json:"dsn_ro_redacted"`
	CredentialsFile string                `json:"credentials_file"`
	CreatedAt       time.Time             `json:"created_at"`
	UpdatedAt       time.Time             `json:"updated_at"`
}

func runInspect(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("inspect")
	var jsonOut bool
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printInspectUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) != 1 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"inspect requires exactly one sandbox name",
			fmt.Sprintf("usage: %s inspect <name> [--json]", cfg.cmdName()),
			nil,
		))
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	detail, err := mgr.Inspect(ctx, parsed.positionals[0])
	if err != nil {
		return reportError(cfg, err)
	}

	portNum := detail.RuntimeState.Port
	if portNum == 0 {
		portNum = detail.Instance.LastPort
	}
	host := firstNonEmpty(detail.RuntimeState.Host, "127.0.0.1")
	dataDir := detail.RuntimeState.DataDir
	if dataDir == "" {
		dataDir = mgr.Layout.DataDir(detail.Instance.ID)
	}
	snaps := detail.Snapshots
	if snaps == nil {
		snaps = []sandbox.SnapshotMeta{}
	}

	if jsonOut {
		payload := struct {
			SchemaVersion int                    `json:"schema_version"`
			Instance      inspectInstanceJSON    `json:"instance"`
			Snapshots     []sandbox.SnapshotMeta `json:"snapshots"`
		}{
			SchemaVersion: sandbox.StateSchemaVersion,
			Instance: inspectInstanceJSON{
				Name:            detail.Instance.Name,
				ID:              detail.Instance.ID,
				Engine:          detail.Instance.Engine,
				Version:         detail.Instance.Version,
				State:           detail.RuntimeState.State,
				Host:            host,
				Port:            portNum,
				Socket:          detail.RuntimeState.Socket,
				Database:        detail.Instance.Database,
				PID:             detail.RuntimeState.DBPID,
				SupervisorPID:   detail.RuntimeState.SupervisorPID,
				DataDir:         dataDir,
				ProjectDir:      detail.Instance.ProjectDir,
				LCTN:            detail.Instance.LCTN,
				RAM:             detail.Instance.RAM,
				Timezone:        detail.Instance.Timezone,
				Provenance:      detail.Instance.Provenance,
				ActiveSnapshot:  detail.Instance.ActiveSnapshot,
				CoWBackend:      detail.CoWBackend,
				DSNRedacted:     detail.DSNRedacted,
				DSNRORedacted:   detail.DSNRORedacted,
				CredentialsFile: detail.CredentialsFile,
				CreatedAt:       detail.Instance.CreatedAt.UTC(),
				UpdatedAt:       detail.Instance.UpdatedAt.UTC(),
			},
			Snapshots: snaps,
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	fmt.Fprintf(cfg.Stdout, "Sandbox:     %s (%s)\n", detail.Instance.Name, detail.Instance.ID)
	fmt.Fprintf(cfg.Stdout, "Engine:      %s@%s\n", detail.Instance.Engine, detail.Instance.Version)
	fmt.Fprintf(cfg.Stdout, "State:       %s\n", detail.RuntimeState.State)
	if portNum > 0 {
		fmt.Fprintf(cfg.Stdout, "Endpoint:    %s:%d\n", host, portNum)
	}
	if detail.RuntimeState.Socket != "" {
		fmt.Fprintf(cfg.Stdout, "Socket:      %s\n", detail.RuntimeState.Socket)
	}
	fmt.Fprintf(cfg.Stdout, "Database:    %s\n", detail.Instance.Database)
	fmt.Fprintf(cfg.Stdout, "DataDir:     %s\n", dataDir)
	fmt.Fprintf(cfg.Stdout, "RAM:         %s\n", detail.Instance.RAM)
	fmt.Fprintf(cfg.Stdout, "Timezone:    %s\n", detail.Instance.Timezone)
	fmt.Fprintf(cfg.Stdout, "LCTN:        %d\n", detail.Instance.LCTN)
	fmt.Fprintf(cfg.Stdout, "Provenance:  %s\n", detail.Instance.Provenance)
	if detail.CoWBackend != "" {
		fmt.Fprintf(cfg.Stdout, "CoW Backend: %s\n", detail.CoWBackend)
	}
	if detail.DSNRedacted != "" {
		fmt.Fprintf(cfg.Stdout, "DSN (rw):    %s\n", detail.DSNRedacted)
	}
	if detail.DSNRORedacted != "" {
		fmt.Fprintf(cfg.Stdout, "DSN (ro):    %s\n", detail.DSNRORedacted)
	}
	fmt.Fprintf(cfg.Stdout, "Credentials: %s\n", detail.CredentialsFile)
	fmt.Fprintf(cfg.Stdout, "Snapshots:   %d\n", len(snaps))
	for _, s := range snaps {
		fmt.Fprintf(cfg.Stdout, "  - %s (%d files, %d bytes, %s)\n", s.Name, s.FileCount, s.TotalBytes, s.CreatedAt.UTC().Format(time.RFC3339))
	}
	return sandbox.ExitOK
}

// --- dsn ---

func printDSNUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s dsn <name> [flags]

Print a formatted connection string for a sandbox. Passwords are redacted by
default unless --with-password is explicitly specified.

Flags:
  --role <rw|ro|admin>                 Database role (default: rw)
  --format <uri|go|jdbc|env|shell|json> Output format (default: uri)
  --with-password                      Include plaintext password in output
`, cfg.cmdName())
}

func runDSN(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("dsn")
	var (
		role         string
		format       string
		withPassword bool
	)
	fs.StringVar(&role, "role", string(sandbox.RoleRW), "role: rw, ro, or admin")
	fs.StringVar(&format, "format", "uri", "format: uri, go, jdbc, env, shell, json")
	fs.BoolVar(&withPassword, "with-password", false, "include plaintext password")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printDSNUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) != 1 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"dsn requires exactly one sandbox name",
			fmt.Sprintf("usage: %s dsn <name> [--role rw|ro|admin] [--format uri|go|jdbc|env|shell|json] [--with-password]", cfg.cmdName()),
			nil,
		))
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	res, err := mgr.DSN(ctx, manager.DSNOptions{
		Name:         parsed.positionals[0],
		Role:         sandbox.Role(strings.ToLower(strings.TrimSpace(role))),
		Format:       format,
		WithPassword: withPassword,
	})
	if err != nil {
		return reportError(cfg, err)
	}

	fmt.Fprintln(cfg.Stdout, res.Formatted)
	if res.Redacted {
		if res.CredentialsFile != "" {
			fmt.Fprintf(cfg.Stderr, "Password file: %s (owner-only); pass --with-password or use '%s exec %s -- <cmd>'\n",
				res.CredentialsFile, cfg.cmdName(), parsed.positionals[0])
		} else if strings.TrimSpace(res.Hint) != "" {
			fmt.Fprintln(cfg.Stderr, res.Hint)
		}
	}
	return sandbox.ExitOK
}

// --- sql ---

func printSQLUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s sql <name> [flags] [-- <extra client args>]

Launch the bundled mysql/mariadb client connected to a running sandbox.

Flags:
  --role <rw|ro|admin>   Database role (default: rw)
  --file <path.sql>      Read SQL input from a local file instead of stdin
`, cfg.cmdName())
}

func runSQL(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("sql")
	var (
		role     string
		filePath string
	)
	fs.StringVar(&role, "role", string(sandbox.RoleRW), "role: rw, ro, or admin")
	fs.StringVar(&filePath, "file", "", "SQL file path to feed on stdin")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printSQLUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if len(parsed.positionals) != 1 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"sql requires exactly one sandbox name",
			fmt.Sprintf("usage: %s sql <name> [--role rw|ro|admin] [--file F.sql] [-- <extra client args>]", cfg.cmdName()),
			nil,
		))
	}

	if len(parsed.afterDashDash) > 0 {
		if err := manager.ValidateExtraSQLClientArgs(parsed.afterDashDash); err != nil {
			return reportError(cfg, err)
		}
	}

	var stdinReader io.Reader = cfg.Stdin
	if strings.TrimSpace(filePath) != "" {
		f, openErr := os.Open(filePath)
		if openErr != nil {
			return reportError(cfg, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("open SQL file %q", filePath), openErr))
		}
		defer func() { _ = f.Close() }()
		stdinReader = f
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	spec, err := mgr.SQLClientCommand(ctx, parsed.positionals[0], sandbox.Role(strings.ToLower(strings.TrimSpace(role))))
	if err != nil {
		return reportError(cfg, err)
	}
	if spec.Cleanup != nil {
		defer spec.Cleanup()
	}

	cmdArgs := make([]string, 0, len(spec.Args)+len(parsed.afterDashDash))
	cmdArgs = append(cmdArgs, spec.Args...)
	cmdArgs = append(cmdArgs, parsed.afterDashDash...)

	cmd := exec.CommandContext(ctx, spec.Binary, cmdArgs...)
	cmd.Env = spec.Env
	cmd.Stdin = stdinReader
	cmd.Stdout = cfg.Stdout
	cmd.Stderr = cfg.Stderr

	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return childExitCode(ee)
		}
		return reportError(cfg, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("execute SQL client %q", spec.Binary), err))
	}
	return sandbox.ExitOK
}

// --- exec ---

func printExecUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s exec <name> [flags] -- <cmd> [args...]

Run a child command with sandbox connection environment variables injected
(DBBOX_DSN, PRODMASK_DSN, MYSQL_HOST, MYSQL_TCP_PORT, MYSQL_USER, MYSQL_PWD,
MYSQL_DB). DATABASE_URL is exported only when --export-database-url is set.

Flags:
  --role <rw|ro|admin>    Database role (default: rw)
  --export-database-url   Also export DATABASE_URL with embedded password
`, cfg.cmdName())
}

func runExec(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("exec")
	var (
		role              string
		exportDatabaseURL bool
	)
	fs.StringVar(&role, "role", string(sandbox.RoleRW), "role: rw, ro, or admin")
	fs.BoolVar(&exportDatabaseURL, "export-database-url", false, "export DATABASE_URL with embedded password")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printExecUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if len(parsed.positionals) != 1 || !parsed.hasDashDash || len(parsed.afterDashDash) == 0 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"exec requires <name> followed by '-- <cmd> [args...]'",
			fmt.Sprintf("usage: %s exec <name> [--role rw|ro|admin] [--export-database-url] -- <cmd> [args...]", cfg.cmdName()),
			nil,
		))
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	envOverrides, err := mgr.BuildExecEnv(ctx, parsed.positionals[0], sandbox.Role(strings.ToLower(strings.TrimSpace(role))), exportDatabaseURL)
	if err != nil {
		return reportError(cfg, err)
	}

	child := exec.CommandContext(ctx, parsed.afterDashDash[0], parsed.afterDashDash[1:]...)
	child.Env = manager.MergeChildEnv(os.Environ(), envOverrides)
	child.Stdin = cfg.Stdin
	child.Stdout = cfg.Stdout
	child.Stderr = cfg.Stderr

	if err := child.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return childExitCode(ee)
		}
		return reportError(cfg, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("execute command %q", parsed.afterDashDash[0]), err))
	}
	return sandbox.ExitOK
}

// --- run ---

func printRunUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s run [up-flags...] [run-flags...] -- <cmd> [args...]

Boot an ephemeral sandbox, run <cmd> with injected database environment
variables, and tear down and delete the sandbox cleanly on exit.

Run Flags:
  --role <rw|ro|admin>           Database role for child env (default: rw)
  --export-database-url          Also export DATABASE_URL with embedded password
  --sandbox-status-file <F.json> Atomically write machine-readable exit status JSON
`, cfg.cmdName())
}

type runStatusPayload struct {
	SandboxExit int  `json:"sandbox_exit"`
	CmdStarted  bool `json:"cmd_started"`
	CmdExit     int  `json:"cmd_exit"`
}

func validateRunStatusFilePath(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	lfi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("inspect status file path %q", path), err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 || lfi.IsDir() || !lfi.Mode().IsRegular() {
		return sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("refusing to write status file %q: path is a symlink, directory, or non-regular file", path),
			nil,
		)
	}
	return nil
}

func writeRunStatusFile(path string, status runStatusPayload) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if err := validateRunStatusFilePath(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("create parent directory for status file %q", path), err)
		}
	}
	data, err := json.Marshal(status)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitStateIO, "encode sandbox status JSON", err)
	}
	data = append(data, '\n')
	if err := sandbox.AtomicWriteFile(path, data, 0o644); err != nil {
		return sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("write sandbox status file %q", path), err)
	}
	return nil
}

func failRunSetup(cfg Config, statusFile string, err error) int {
	code := sandbox.ExitCode(err)
	fmt.Fprintf(cfg.Stderr, "%s: setup failed (exit %d): %s\n", cfg.cmdName(), code, err.Error())
	if werr := writeRunStatusFile(statusFile, runStatusPayload{
		SandboxExit: code,
		CmdStarted:  false,
		CmdExit:     0,
	}); werr != nil {
		fmt.Fprintf(cfg.Stderr, "%s: %v\n", cfg.cmdName(), werr)
	}
	return code
}

func runEphemeralCommand(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("run")
	var (
		f                 upFlagValues
		role              string
		exportDatabaseURL bool
		statusFile        string
	)
	bindUpFlags(fs, &f, false)
	fs.StringVar(&role, "role", string(sandbox.RoleRW), "role: rw, ro, or admin")
	fs.BoolVar(&exportDatabaseURL, "export-database-url", false, "export DATABASE_URL with embedded password")
	fs.StringVar(&statusFile, "sandbox-status-file", "", "path to write atomic sandbox/command exit status JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printRunUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	if err != nil {
		return failRunSetup(cfg, statusFile, err)
	}
	if len(parsed.positionals) > 0 || !parsed.hasDashDash || len(parsed.afterDashDash) == 0 {
		usageErr := sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"run requires '-- <cmd> [args...]'",
			fmt.Sprintf("usage: %s run [up-flags...] [--export-database-url] [--sandbox-status-file F.json] -- <cmd> [args...]", cfg.cmdName()),
			nil,
		)
		return failRunSetup(cfg, statusFile, usageErr)
	}
	if err := validateRunStatusFilePath(statusFile); err != nil {
		return reportError(cfg, err)
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return failRunSetup(cfg, statusFile, err)
	}

	upOpts := f.toUpOptions(parsed, cfg)
	upOpts.Ephemeral = true

	runOpts := manager.RunOptions{
		UpOptions:         upOpts,
		Role:              sandbox.Role(strings.ToLower(strings.TrimSpace(role))),
		ExportDatabaseURL: exportDatabaseURL,
	}

	var (
		cmdStarted bool
		cmdExit    int
		cmdStartEr error
	)

	childArgs := parsed.afterDashDash
	runErr := mgr.RunEphemeral(ctx, runOpts, func(_ manager.UpResult, envOverrides []string) error {
		child := exec.CommandContext(ctx, childArgs[0], childArgs[1:]...)
		child.Env = manager.MergeChildEnv(os.Environ(), envOverrides)
		child.Stdin = cfg.Stdin
		child.Stdout = cfg.Stdout
		child.Stderr = cfg.Stderr

		if startErr := child.Start(); startErr != nil {
			cmdStartEr = startErr
			return nil
		}
		cmdStarted = true
		if waitErr := child.Wait(); waitErr != nil {
			var ee *exec.ExitError
			if errors.As(waitErr, &ee) {
				cmdExit = childExitCode(ee)
			} else {
				cmdExit = sandbox.ExitRuntime
				cmdStartEr = waitErr
			}
		}
		return nil
	})

	if !cmdStarted {
		if cmdStartEr != nil {
			execErr := sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("start command %q", childArgs[0]), cmdStartEr)
			fmt.Fprintf(cfg.Stderr, "%s: %v\n", cfg.cmdName(), execErr)
			if werr := writeRunStatusFile(statusFile, runStatusPayload{
				SandboxExit: sandbox.ExitOK,
				CmdStarted:  false,
				CmdExit:     sandbox.ExitRuntime,
			}); werr != nil {
				fmt.Fprintf(cfg.Stderr, "%s: %v\n", cfg.cmdName(), werr)
				return sandbox.ExitCode(werr)
			}
			return sandbox.ExitRuntime
		}
		if runErr != nil {
			return failRunSetup(cfg, statusFile, runErr)
		}
	}

	if cmdStartEr != nil {
		fmt.Fprintf(cfg.Stderr, "%s: command error: %v\n", cfg.cmdName(), cmdStartEr)
	}
	sandboxExit := sandbox.ExitOK
	if runErr != nil {
		sandboxExit = sandbox.ExitCode(runErr)
		fmt.Fprintf(cfg.Stderr, "%s: teardown error (exit %d): %v\n", cfg.cmdName(), sandboxExit, runErr)
	}

	if werr := writeRunStatusFile(statusFile, runStatusPayload{
		SandboxExit: sandboxExit,
		CmdStarted:  true,
		CmdExit:     cmdExit,
	}); werr != nil {
		fmt.Fprintf(cfg.Stderr, "%s: %v\n", cfg.cmdName(), werr)
		return sandbox.ExitCode(werr)
	}
	return cmdExit
}

// --- rm ---

func printRemoveUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, "Usage: %s rm <name> [--force] [--json]\n\nRemove a sandbox and all of its snapshots.\n", cfg.cmdName())
}

func runRemove(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("rm")
	var (
		force   bool
		jsonOut bool
	)
	fs.BoolVar(&force, "force", false, "stop running sandbox before removing")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printRemoveUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) != 1 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"rm requires exactly one sandbox name",
			fmt.Sprintf("usage: %s rm <name> [--force] [--json]", cfg.cmdName()),
			nil,
		))
	}

	name := parsed.positionals[0]
	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}
	if err := mgr.Remove(ctx, name, force); err != nil {
		return reportError(cfg, err)
	}

	if jsonOut {
		payload := struct {
			SchemaVersion int    `json:"schema_version"`
			Removed       string `json:"removed"`
		}{
			SchemaVersion: sandbox.StateSchemaVersion,
			Removed:       name,
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}
	fmt.Fprintf(cfg.Stdout, "Removed sandbox %s\n", name)
	return sandbox.ExitOK
}

// --- prune ---

func printPruneUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s prune [flags]

Reconcile interrupted restore intents, clean orphaned staging directories,
remove aged stopped/crashed sandboxes, and prune dangling registry entries.

Flags:
  --older-than <duration>  Age threshold for stopped/crashed sandboxes (default: 7d; 0s disables age removal)
  --dry-run                Preview actions without deleting state
  --json                   Emit machine-readable JSON
`, cfg.cmdName())
}

func runPrune(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("prune")
	var (
		olderThanStr string
		dryRun       bool
		jsonOut      bool
	)
	fs.StringVar(&olderThanStr, "older-than", "7d", "age threshold for removing stopped sandboxes")
	fs.BoolVar(&dryRun, "dry-run", false, "preview prune actions without modifying state")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printPruneUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) > 0 {
		return reportError(cfg, sandbox.NewExitError(sandbox.ExitUsage, "prune takes no positional arguments", nil))
	}

	olderThan, err := parseDurationWithDays("--older-than", olderThanStr)
	if err != nil {
		return reportError(cfg, err)
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	res, err := mgr.Prune(ctx, manager.PruneOptions{
		OlderThan: olderThan,
		DryRun:    dryRun,
	})
	if err != nil {
		return reportError(cfg, err)
	}

	if jsonOut {
		nonNil := func(s []string) []string {
			if s == nil {
				return []string{}
			}
			return s
		}
		payload := struct {
			SchemaVersion       int      `json:"schema_version"`
			DryRun              bool     `json:"dry_run"`
			ReconciledIntents   []string `json:"reconciled_intents"`
			StoppedOrphans      []string `json:"stopped_orphans"`
			CleanedOrphanDirs   []string `json:"cleaned_orphan_dirs"`
			RemovedInstances    []string `json:"removed_instances"`
			SkippedLocked       []string `json:"skipped_locked"`
			PrunedDanglingNames []string `json:"pruned_dangling_names"`
			PrunedPortCount     int      `json:"pruned_port_count"`
		}{
			SchemaVersion:       sandbox.StateSchemaVersion,
			DryRun:              res.DryRun,
			ReconciledIntents:   nonNil(res.ReconciledIntents),
			StoppedOrphans:      nonNil(res.StoppedOrphans),
			CleanedOrphanDirs:   nonNil(res.CleanedOrphanDirs),
			RemovedInstances:    nonNil(res.RemovedInstances),
			SkippedLocked:       nonNil(res.SkippedLocked),
			PrunedDanglingNames: nonNil(res.PrunedDanglingNames),
			PrunedPortCount:     res.PrunedPortCount,
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	prefix := "Pruned"
	if res.DryRun {
		prefix = "Dry-run prune"
	}
	fmt.Fprintf(cfg.Stdout, "%s: %d reconciled intent(s), %d stopped orphan(s), %d orphan dir(s), %d removed instance(s), %d dangling name(s), %d stale port(s)\n",
		prefix,
		len(res.ReconciledIntents),
		len(res.StoppedOrphans),
		len(res.CleanedOrphanDirs),
		len(res.RemovedInstances),
		len(res.PrunedDanglingNames),
		res.PrunedPortCount,
	)
	if len(res.SkippedLocked) > 0 {
		fmt.Fprintf(cfg.Stdout, "Skipped %d active/locked instance(s).\n", len(res.SkippedLocked))
	}
	return sandbox.ExitOK
}
