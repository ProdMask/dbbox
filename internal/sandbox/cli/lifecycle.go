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

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/loader"
	"github.com/ProdMask/dbbox/internal/sandbox/manager"
	"github.com/ProdMask/dbbox/internal/sandbox/snapshot"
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
	bufferPool    string
	cpus          int
	minFreeRAM    string
	minFreeRAMMB  int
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
	keepOnError   bool
	offline       bool
}

// bindUpFlags binds the flags of up. Without named it leaves out those that
// mean nothing for run.
func bindUpFlags(fs *flag.FlagSet, f *upFlagValues, named bool, cfg Config) {
	if cfg.hasGate() {
		fs.StringVar(&f.evidence, "evidence", "", "evidence file proving --from dump provenance")
		fs.BoolVar(&f.allowUnmasked, "allow-unmasked", false, "allow loading dumps flagged by pre-flight privacy gate")
		fs.BoolVar(&f.noScan, "no-scan", false, "ask to load the dump without a scan")
	}
	fs.StringVar(&f.engine, "engine", "", "engine specification (default: mysql@8.4)")
	fs.StringVar(&f.engineDir, "engine-dir", "", "air-gapped or custom engine basedir override")
	fs.StringVar(&f.from, "from", "", "load initial SQL dump (.sql, .sql.gz, or '-' for stdin)")
	fs.StringVar(&f.db, "db", "", "initial application database name (default: app)")
	fs.IntVar(&f.port, "port", 0, "bind port on 127.0.0.1 (0 = auto-assign from 23100-23999)")
	fs.StringVar(&f.bufferPool, "buffer-pool", "", "InnoDB buffer pool size (default: 64M)")
	fs.IntVar(&f.cpus, "cpus", 0, "CPU affinity limit intersected with inherited mask (0 = inherit)")
	fs.StringVar(&f.minFreeRAM, "min-free-ram", "", "pre-boot host free-RAM guardrail (0 = disabled)")
	fs.StringVar(&f.sqlMode, "sql-mode", "", "override server sql_mode")
	fs.StringVar(&f.timezone, "timezone", "", "SYSTEM or numeric UTC offset -13:59..+14:00 (default: +00:00)")
	fs.Var(&f.lctn, "lower-case-table-names", "init-only lower_case_table_names (0, 1, or 2)")
	fs.StringVar(&f.bootTimeout, "boot-timeout", "", "max wait for daemon readiness (default: 2m)")
	if named {
		fs.StringVar(&f.name, "name", "", "sandbox name (default: current directory basename)")
		fs.StringVar(&f.ttl, "ttl", "", "wall-clock auto-shutdown lifetime (default: 0s)")
		fs.StringVar(&f.idleTTL, "idle-ttl", "", "inactivity auto-shutdown duration (default: 0s)")
		fs.BoolVar(&f.ephemeral, "ephemeral", false, "foreground mode: tear down and remove on exit/signal")
		fs.BoolVar(&f.recreate, "recreate", false, "stop and rebuild an existing sandbox cleanly")
		fs.BoolVar(&f.force, "force", false, "allow --recreate to wipe existing snapshots")
		fs.StringVar(&f.snapAfterLoad, "snap-after-load", "", "save a snapshot after the --from load")
		fs.BoolVar(&f.keepOnError, "keep-on-error", false, "retain newly created sandbox if --from load fails")
	}
	fs.BoolVar(&f.offline, "offline", false, "disable network engine downloads")
}

// parseValues turns "7d" into what Go calls a duration, and the size of
// --min-free-ram into MB. The rest is checked later.
func (f *upFlagValues) parseValues() (err error) {
	for flagName, value := range map[string]*string{"--ttl": &f.ttl, "--idle-ttl": &f.idleTTL, "--boot-timeout": &f.bootTimeout} {
		if strings.Contains(*value, "d") {
			d, err := parseDurationWithDays(flagName, *value)
			if err != nil {
				return err
			}
			*value = d.String()
		}
	}
	f.minFreeRAMMB, err = sandbox.ParseMinFreeRAM(f.minFreeRAM)
	return err
}

// notEmpty refuses a flag with an empty value, which would count as not given.
func notEmpty(parsed parsedArgs, name, value string) error {
	if parsed.visited[name] && strings.TrimSpace(value) == "" {
		return sandbox.NewExitErrorWithHint(sandbox.ExitUsage, "--"+name+" is empty", "is a variable in your command not set?", nil)
	}
	return nil
}

// checkSQLMode refuses an empty --sql-mode: nothing tells what it should mean.
func (f *upFlagValues) checkSQLMode(parsed parsedArgs) error {
	if parsed.visited["sql-mode"] && strings.TrimSpace(f.sqlMode) == "" {
		return sandbox.NewExitErrorWithHint(sandbox.ExitUsage, "--sql-mode is empty", "'--sql-mode default' is the mode that the server has by itself", nil)
	}
	return nil
}

func (f *upFlagValues) toUpOptions(parsed parsedArgs, cfg Config) manager.UpOptions {
	projectDir := ""
	if wd, err := cfg.Getwd(); err == nil {
		projectDir = wd
	}

	sqlMode, sqlModeGiven := manager.SQLModeOption(f.sqlMode)

	offline := f.offline
	if !parsed.visited["offline"] {
		offline = sandbox.OfflineByEnv(cfg.Getenv)
	}

	opts := manager.UpOptions{
		Name:            f.name,
		ProjectDir:      projectDir,
		Engine:          f.engine,
		EngineDir:       f.engineDir,
		FromDump:        f.from,
		EvidencePath:    f.evidence,
		Database:        f.db,
		Port:            f.port,
		RAM:             f.bufferPool,
		CPUs:            f.cpus,
		MinFreeRAMMB:    f.minFreeRAMMB,
		SQLMode:         sqlMode,
		PortGiven:       parsed.visited["port"],
		CPUsGiven:       parsed.visited["cpus"],
		MinFreeRAMGiven: parsed.visited["min-free-ram"],
		SQLModeGiven:    sqlModeGiven,
		Timezone:        f.timezone,
		LCTN:            f.lctn.Ptr(),
		BootTimeout:     f.bootTimeout,
		TTL:             f.ttl,
		IdleTTL:         f.idleTTL,
		Ephemeral:       f.ephemeral,
		Recreate:        f.recreate,
		Force:           f.force,
		SnapAfterLoad:   f.snapAfterLoad,
		AllowUnmasked:   f.allowUnmasked,
		NoScan:          f.noScan,
		KeepOnError:     f.keepOnError,
		Offline:         offline,

		Stdin: cfg.Stdin,
	}
	opts.DefaultsFromEnv(cfg.Getenv)
	return opts
}

// notNil makes JSON print an empty list and not null.
func notNil[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

// copyMethodText tells people whether a snapshot needs space of its own.
func copyMethodText(method string) string {
	switch method {
	case snapshot.BackendAPFSClonefile:
		return "shared blocks (APFS)"
	case snapshot.BackendLinuxFIClone:
		return "shared blocks (reflink)"
	case snapshot.BackendWindowsReFS:
		return "shared blocks (ReFS)"
	}
	return "full copy"
}

func printWarnings(cfg Config, res manager.UpResult) {
	for _, w := range res.Warnings {
		if strings.TrimSpace(w) != "" {
			cfg.warn(w)
		}
	}
}

func writeUpOutput(cfg Config, res manager.UpResult, jsonOut bool, ephemeral bool) error {
	if jsonOut {
		return writeJSON(cfg.Stdout, struct {
			SchemaVersion int              `json:"schema_version"`
			Action        manager.UpAction `json:"action"`
			Sandbox       manager.Sandbox  `json:"sandbox"`
			BootMS        int64            `json:"boot_ms"`
			LoadMS        int64            `json:"load_ms"`
			Warnings      []string         `json:"warnings"`
		}{sandbox.OutputVersion, res.Action, res.Sandbox, res.BootMS, res.LoadMS, notNil(res.Warnings)})
	}

	printWarnings(cfg, res)

	verb := "Started"
	switch {
	case ephemeral:
		verb = "Started temporary"
	case res.Action == manager.UpAttached:
		verb = "Attached to"
	case res.Action == manager.UpRecreated:
		verb = "Recreated"
	}

	fmt.Fprintf(cfg.Stdout, "%s sandbox %s (%s@%s)\n", verb, res.Name, res.Engine, res.Version)
	fmt.Fprintf(cfg.Stdout, "  ID:          %s\n", res.ID)
	if res.EngineDir != "" {
		fmt.Fprintf(cfg.Stdout, "  Engine dir:  %s (%s)\n", res.EngineDir, res.EngineSource)
	}
	fmt.Fprintf(cfg.Stdout, "  State:       %s\n", res.State)
	fmt.Fprintf(cfg.Stdout, "  Endpoint:    %s:%d\n", res.Host, res.Port)
	if res.Socket != "" {
		fmt.Fprintf(cfg.Stdout, "  Socket:      %s\n", res.Socket)
	}
	fmt.Fprintf(cfg.Stdout, "  Database:    %s\n", res.Database)
	if cfg.hasGate() {
		fmt.Fprintf(cfg.Stdout, "  Provenance:  %s\n", res.Provenance)
	}
	fmt.Fprintf(cfg.Stdout, "  Snapshots:   %s\n", copyMethodText(res.CopyMethod))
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
		fmt.Fprintln(cfg.Stdout, "The sandbox is deleted when you press Ctrl+C.")
	}
	return nil
}

// --- up ---

// gateHelp returns the help lines that exist only with a load gate.
func gateHelp(cfg Config) (evidence, scan string) {
	if cfg.hasGate() {
		evidence = `
  --evidence <file.json>           File that proves where the dump of --from comes from`
		scan = `
  --allow-unmasked                 Load the dump although the check warns about its content
  --no-scan                        Ask to load the dump without a scan; the check decides`
	}
	return evidence, scan
}

func printUpUsage(w io.Writer, cfg Config) {
	evidence, scan := gateHelp(cfg)
	fmt.Fprintf(w, `Usage: %s up [name] [flags]

Create a sandbox, or start one that is stopped. If it runs already, only show how
to connect. Without a name it gets the name of the current folder.

Flags:
  --name <name>                    Another way to give the name
  --engine <spec>                  mysql@8.4 (default), mysql@8.0, mariadb@11.8, mariadb@10.11
  --engine-dir <folder>            Use the server in this folder and don't download one
  --from <file.sql[.gz]|->         Load a dump into the new sandbox, '-' reads standard input. The
                                   DEFINER of views, triggers and routines is left out. Before you
                                   use '-', run 'engine install': mysqldump can give up when it has
                                   to wait for the download. Give Windows PowerShell 5 a file:
                                   its pipes turn accented letters into "?"%s
  --db <name>                      Name of the database (default: app)
  --port <0|1024-65535>            Port on 127.0.0.1 (default: a free one from 23100 to 23999; 0 lets a
                                   sandbox with a fixed port take a free one again)
  --buffer-pool <size>             InnoDB buffer pool, 16M to 64G (default: 64M). The server
                                   itself needs some more memory
  --cpus <N>                       Use only N processors (Windows and Linux; default: 0, all)
  --min-free-ram <size>            Don't start with less free memory than this, such as 2G or
                                   2048M (default: 0, any)
  --sql-mode <mode>                sql_mode of the server; 'default' is what it has by itself
  --timezone <zone>                SYSTEM or an offset such as +02:00 (default: +00:00)
  --lower-case-table-names <0|1|2> The server setting of this name, only for a new sandbox
  --boot-timeout <duration>        How long to wait until the server is ready (default: 2m)
  --ttl <duration>                 Stop the server after this time (default: never)
  --idle-ttl <duration>            Stop the server when nobody used it for this time (default: never)
  --ephemeral                      Wait in the foreground, and delete the sandbox on Ctrl+C
  --recreate                       Delete an existing sandbox and create it again. The dump file and
                                   the engine are checked first. If the start or the load fails
                                   after that, the old sandbox is gone
  --force                          With --recreate: also delete the snapshots of the old sandbox
  --snap-after-load <name>         Save a snapshot when the dump of --from is loaded%s
  --keep-on-error                  Keep the new sandbox and its logs if the start or the load fails
  --offline                        Don't download anything
  --json                           Print JSON

A sandbox that exists keeps every setting that you leave out.
Durations look like 30s, 45m, 12h or 7d.
`, cfg.cmdName(), evidence, scan)
}

func runUp(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("up")
	var f upFlagValues
	var jsonOut bool
	bindUpFlags(fs, &f, true, cfg)
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printUpUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if n := len(parsed.positionals); n > 1 || parsed.hasDashDash || (n == 1 && parsed.visited["name"]) {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"up takes one sandbox name at most",
			fmt.Sprintf("usage: %s up [name] [flags]", cfg.cmdName()),
			nil,
		))
	} else if n == 1 {
		f.name = parsed.positionals[0]
	} else if err := notEmpty(parsed, "name", f.name); err != nil {
		return reportError(cfg, err)
	}
	if err := notEmpty(parsed, "from", f.from); err != nil {
		return reportError(cfg, err)
	}
	switch strings.ToLower(filepath.Ext(f.name)) {
	case ".sql", ".gz", ".zip", ".zst", ".xz", ".bz2":
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("%q is the name of a file, not of a sandbox", f.name),
			fmt.Sprintf("to load a dump: %s up <name> --from %s", cfg.cmdName(), f.name),
			nil,
		))
	}
	if err := f.parseValues(); err != nil {
		return reportError(cfg, err)
	}
	if err := f.checkSQLMode(parsed); err != nil {
		return reportError(cfg, err)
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
			if err := writeUpOutput(cfg, res, jsonOut, true); err != nil {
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
	if err := writeUpOutput(cfg, res, jsonOut, false); err != nil {
		return reportError(cfg, err)
	}
	return sandbox.ExitOK
}

// --- down ---

func printDownUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s down [name] [flags]

Stop a sandbox, its data stays. Without a name it stops the sandbox that has the
name of the current folder.

Flags:
  --all                 Stop all sandboxes
  --rm                  Then delete the sandbox and its snapshots
  --timeout <duration>  How long to wait for the server to end (default: 60s)
  --force               Kill the server when it has not ended by then
  --slow-shutdown       Let InnoDB finish all its background work before it ends
  --json                Print JSON
`, cfg.cmdName())
}

func runDown(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("down")
	var (
		all          bool
		remove       bool
		timeoutStr   string
		force        bool
		slowShutdown bool
		jsonOut      bool
	)
	fs.BoolVar(&all, "all", false, "stop all registered sandboxes")
	fs.BoolVar(&remove, "rm", false, "remove sandbox after stopping")
	fs.StringVar(&timeoutStr, "timeout", "60s", "how long to wait for the server to end")
	fs.BoolVar(&force, "force", false, "kill the server when the timeout is over")
	fs.BoolVar(&slowShutdown, "slow-shutdown", false, "full slow InnoDB flush during shutdown")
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

	timeout, err := parseDurationWithDays("--timeout", timeoutStr)
	if err != nil {
		return reportError(cfg, err)
	}
	if timeout == 0 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("invalid --timeout %q: must be more than zero", timeoutStr),
			"use a duration such as 30s or 1m",
			nil,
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
		Name:         name,
		ProjectDir:   projectDir,
		All:          all,
		Remove:       remove,
		Force:        force,
		SlowShutdown: slowShutdown,
		Timeout:      timeout,
	})
	if err != nil && len(res.Failed) == 0 {
		return reportError(cfg, err)
	}

	type failure struct {
		Name    string         `json:"name"`
		Reason  sandbox.Reason `json:"reason"` // "" when none fits
		Message string         `json:"message"`
	}
	failed := []failure{}
	for _, f := range res.Failed {
		reportError(cfg, f.Err)
		failed = append(failed, failure{f.Name, sandbox.ReasonOf(f.Err), f.Err.Error()})
	}
	code := sandbox.ExitOK
	if err != nil {
		code = sandbox.ExitCode(err)
	}

	if jsonOut {
		payload := struct {
			SchemaVersion int       `json:"schema_version"`
			Stopped       []string  `json:"stopped"`
			Removed       []string  `json:"removed"`
			Failed        []failure `json:"failed"`
		}{
			SchemaVersion: sandbox.OutputVersion,
			Stopped:       notNil(res.Stopped),
			Removed:       notNil(res.Removed),
			Failed:        failed,
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return code
	}

	if len(res.Stopped) == 0 && len(res.Removed) == 0 && len(failed) == 0 {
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
	return code
}

// --- ls ---

func printListUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s ls [flags]

List all sandboxes.

Flags:
  --json  Print JSON
`, cfg.cmdName())
}

// stateText is the state as people see it. JSON has the parts in fields.
func stateText(inst sandbox.Instance, rt sandbox.RuntimeState) string {
	text := string(rt.State)
	if rt.State == sandbox.StateRunning && rt.StopRequestedAt != nil {
		text += " (shutting down)"
	}
	if inst.LoadState == sandbox.LoadStateLoading {
		text += " (load not finished)"
	}
	return text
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
		rows := make([]manager.Sandbox, 0, len(items))
		for _, it := range items {
			rows = append(rows, it.Sandbox)
		}
		payload := struct {
			SchemaVersion int               `json:"schema_version"`
			Sandboxes     []manager.Sandbox `json:"sandboxes"`
		}{
			SchemaVersion: sandbox.OutputVersion,
			Sandboxes:     rows,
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
	gateColumn := func(s string) string {
		if cfg.hasGate() {
			return s + "\t"
		}
		return ""
	}
	fmt.Fprintln(tw, "NAME\tENGINE\tSTATE\tPORT\tDATABASE\t"+gateColumn("PROVENANCE")+"SNAPSHOTS")
	for _, it := range items {
		portStr := "-"
		if it.Port > 0 {
			portStr = fmt.Sprintf("%d", it.Port)
		}
		state := stateText(it.Instance, it.RuntimeState)
		if it.Problem != "" {
			state += " (unreadable)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s%d\n",
			it.Instance.Name,
			firstNonEmpty(strings.Trim(it.Instance.Engine+"@"+it.Instance.Version, "@"), "-"),
			state,
			portStr,
			firstNonEmpty(it.Instance.Database, "-"),
			gateColumn(firstNonEmpty(string(it.Instance.Provenance), "-")),
			it.SnapshotCount,
		)
	}
	_ = tw.Flush()
	for _, it := range items {
		if it.Problem != "" {
			cfg.warn(it.Instance.Name + ": " + it.Problem)
		}
	}
	return sandbox.ExitOK
}

// --- inspect ---

func printInspectUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s inspect <name> [flags]

Show the settings, the state and the snapshots of a sandbox.

Flags:
  --json  Print JSON
`, cfg.cmdName())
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

	if jsonOut {
		payload := struct {
			SchemaVersion int                `json:"schema_version"`
			Sandbox       manager.Sandbox    `json:"sandbox"`
			Snapshots     []manager.Snapshot `json:"snapshots"`
		}{
			SchemaVersion: sandbox.OutputVersion,
			Sandbox:       detail.Sandbox,
			Snapshots:     snapshotsOf(detail.Snapshots),
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	fmt.Fprintf(cfg.Stdout, "Sandbox:     %s (%s)\n", detail.Name, detail.ID)
	fmt.Fprintf(cfg.Stdout, "Engine:      %s@%s\n", detail.Engine, detail.Version)
	if detail.EngineDir != "" {
		fmt.Fprintf(cfg.Stdout, "Engine dir:  %s (%s)\n", detail.EngineDir, detail.EngineSource)
	}
	fmt.Fprintf(cfg.Stdout, "State:       %s\n", stateText(detail.Instance, detail.RuntimeState))
	if detail.Port > 0 {
		fmt.Fprintf(cfg.Stdout, "Endpoint:    %s:%d\n", detail.Host, detail.Port)
	}
	if detail.Socket != "" {
		fmt.Fprintf(cfg.Stdout, "Socket:      %s\n", detail.Socket)
	}
	fmt.Fprintf(cfg.Stdout, "Database:    %s\n", detail.Database)
	fmt.Fprintf(cfg.Stdout, "Data folder: %s\n", detail.DataDir)
	fmt.Fprintf(cfg.Stdout, "Buffer pool: %s\n", detail.BufferPool)
	fmt.Fprintf(cfg.Stdout, "Timezone:    %s\n", detail.Timezone)
	fmt.Fprintf(cfg.Stdout, "Table names: lower_case_table_names=%d\n", detail.LCTN)
	if cfg.hasGate() {
		fmt.Fprintf(cfg.Stdout, "Provenance:  %s\n", detail.Provenance)
	}
	if detail.DSNRedacted != "" {
		fmt.Fprintf(cfg.Stdout, "DSN (rw):    %s\n", detail.DSNRedacted)
	}
	if detail.DSNRORedacted != "" {
		fmt.Fprintf(cfg.Stdout, "DSN (ro):    %s\n", detail.DSNRORedacted)
	}
	fmt.Fprintf(cfg.Stdout, "Credentials: %s\n", detail.CredentialsFile)
	fmt.Fprintf(cfg.Stdout, "Snapshots:   %d (%s)\n", len(detail.Snapshots), copyMethodText(detail.CopyMethod))
	for _, s := range detail.Snapshots {
		fmt.Fprintf(cfg.Stdout, "  - %s (%d files, %d bytes, %s)\n", s.Name, s.FileCount, s.TotalBytes, s.CreatedAt.UTC().Format(time.RFC3339))
	}
	return sandbox.ExitOK
}

// --- dsn ---

func printDSNUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s dsn <name> [flags]

Print the connection string of a running sandbox, without the password.

Flags:
  --role <rw|ro|admin>                  Account to connect with (default: rw)
  --format <uri|go|jdbc|env|shell|json> Form of the output (default: uri)
  --json                                The same as --format json
  --with-password                       Print the password, too. env and shell then also
                                        have DATABASE_URL
`, cfg.cmdName())
}

func runDSN(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("dsn")
	var (
		role         string
		format       string
		withPassword bool
		jsonOut      bool
	)
	fs.StringVar(&role, "role", string(sandbox.RoleRW), "role: rw, ro, or admin")
	fs.StringVar(&format, "format", "uri", "format: uri, go, jdbc, env, shell, json")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")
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
	if jsonOut {
		if parsed.visited["format"] && !strings.EqualFold(strings.TrimSpace(format), "json") {
			return reportError(cfg, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("--json cannot be combined with --format %s", format), nil))
		}
		format = "json"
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
	fmt.Fprintf(w, `Usage: %s sql <name> [flags] [-- <arguments for the client>]

Open the mysql or mariadb client that belongs to the server of a running sandbox.

With --file, or when the input does not come from a terminal, the client runs
with --binary-mode: it sends SQL and knows DELIMITER, but no other command of
its own, such as source, system, \! or \G. For a script of your own that needs
them add '-- --skip-binary-mode'.

The exit code is that of the client, or 125 if %s itself failed.

Flags:
  -e, --execute <sql>    Run this SQL and exit
  --role <rw|ro|admin>   Account to connect with (default: rw)
  --file <file.sql[.gz]> Run the SQL in this file, '-' is standard input. Give Windows
                         PowerShell 5 a file: its pipes turn accented letters into "?"
`, cfg.cmdName(), cfg.cmdName())
}

func runSQL(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("sql")
	var (
		role     string
		filePath string
		execSQL  string
	)
	fs.StringVar(&role, "role", string(sandbox.RoleRW), "role: rw, ro, or admin")
	fs.StringVar(&filePath, "file", "", "SQL file path to feed on stdin")
	fs.StringVar(&execSQL, "e", "", "SQL to run")
	fs.StringVar(&execSQL, "execute", "", "SQL to run")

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
			fmt.Sprintf("usage: %s sql <name> [--role rw|ro|admin] [-e SQL | --file F.sql] [-- <extra client args>]", cfg.cmdName()),
			nil,
		))
	}

	execute := parsed.visited["e"] || parsed.visited["execute"]
	if execute && strings.TrimSpace(execSQL) == "" {
		return reportError(cfg, sandbox.NewExitError(sandbox.ExitUsage, "-e needs an SQL statement", nil))
	}
	if err := notEmpty(parsed, "file", filePath); err != nil {
		return reportError(cfg, err)
	}
	if execute && strings.TrimSpace(filePath) != "" {
		return reportError(cfg, sandbox.NewExitError(sandbox.ExitUsage, "use either -e or --file, not both", nil))
	}

	if len(parsed.afterDashDash) > 0 {
		if err := manager.ValidateExtraSQLClientArgs(parsed.afterDashDash); err != nil {
			return reportError(cfg, err)
		}
	}

	var stdinReader io.Reader = cfg.Stdin
	if strings.TrimSpace(filePath) != "" {
		open := func() (io.ReadCloser, error) { return loader.OpenDump(filePath) }
		if filePath == "-" {
			open = func() (io.ReadCloser, error) { return loader.OpenInput(ctx, cfg.Stdin) }
		}
		f, openErr := open()
		if openErr != nil {
			return reportError(cfg, openErr)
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

	cmdArgs := make([]string, 0, len(spec.Args)+len(parsed.afterDashDash)+1)
	cmdArgs = append(cmdArgs, spec.Args...)
	if execute {
		cmdArgs = append(cmdArgs, "--execute="+execSQL)
	} else if !isTerminal(stdinReader) && !hasExecuteArg(parsed.afterDashDash) {
		// The caller's own arguments come later and win.
		cmdArgs = append(cmdArgs, "--binary-mode")
	}
	cmdArgs = append(cmdArgs, parsed.afterDashDash...)

	cmd := exec.Command(spec.Binary, cmdArgs...)
	cmd.Env = spec.Env
	cmd.Stdin = stdinReader
	cmd.Stdout = cfg.Stdout
	cmd.Stderr = cfg.Stderr

	_, code, err := runChild(ctx, cmd, true)
	if err != nil {
		fmt.Fprintf(cfg.Stderr, "%s: run the SQL client %q: %v\n", cfg.cmdName(), spec.Binary, err)
	}
	return code
}

// hasExecuteArg reports whether the client gets its SQL from -e or --execute.
func hasExecuteArg(args []string) bool {
	for _, arg := range args {
		if strings.HasPrefix(arg, "--exec") {
			return true
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") {
			// -D takes the rest of the argument as its value.
			flags, _, _ := strings.Cut(arg, "D")
			if strings.Contains(flags, "e") {
				return true
			}
		}
	}
	return false
}

// --- exec ---

func printExecUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s exec <name> [flags] -- <cmd> [args...]

Run a command that connects to a running sandbox through its environment:
DATABASE_URL, DBBOX_DSN, DBBOX_PASSWORD, MYSQL_HOST, MYSQL_TCP_PORT, MYSQL_USER,
MYSQL_PWD and MYSQL_DB. A DATABASE_URL and all MYSQL_* and MARIADB_* variables
that are already set are replaced or left out, so the command can't reach
another database through them.

The exit code is that of <cmd>, 127 if it was not found, 126 if it can't be run,
and 125 if %s itself failed.

Flags:
  --role <rw|ro|admin>  Account to connect with (default: rw)
`, cfg.cmdName(), cfg.cmdName())
}

func runExec(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("exec")
	var role string
	fs.StringVar(&role, "role", string(sandbox.RoleRW), "role: rw, ro, or admin")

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
			fmt.Sprintf("usage: %s exec <name> [--role rw|ro|admin] -- <cmd> [args...]", cfg.cmdName()),
			nil,
		))
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	envOverrides, err := mgr.BuildExecEnv(ctx, parsed.positionals[0], sandbox.Role(strings.ToLower(strings.TrimSpace(role))))
	if err != nil {
		return reportError(cfg, err)
	}

	child := exec.Command(parsed.afterDashDash[0], parsed.afterDashDash[1:]...)
	child.Env = manager.MergeChildEnv(os.Environ(), envOverrides)
	child.Stdin = cfg.Stdin
	child.Stdout = cfg.Stdout
	child.Stderr = cfg.Stderr

	// On a terminal the command may be a shell or another client.
	_, code, err := runChild(ctx, child, isTerminal(cfg.Stdin))
	if err != nil {
		fmt.Fprintf(cfg.Stderr, "%s: run the command %q: %v\n", cfg.cmdName(), parsed.afterDashDash[0], err)
	}
	return code
}

// --- run ---

func printRunUsage(w io.Writer, cfg Config) {
	evidence, scan := gateHelp(cfg)
	fmt.Fprintf(w, `Usage: %s run [flags] -- <cmd> [args...]

Run a command against a temporary sandbox, which is deleted at the end. <cmd>
gets the same variables as with 'exec', DATABASE_URL among them. The exit code
is that of <cmd>, or 125, 126 or 127 as with 'exec'.

Flags:
  --engine <spec>                  mysql@8.4 (default), mysql@8.0, mariadb@11.8, mariadb@10.11
  --engine-dir <folder>            Use the server in this folder and don't download one
  --from <file.sql[.gz]|->         Load a dump before <cmd> runs, '-' reads standard input. The
                                   DEFINER of views, triggers and routines is left out. Before you
                                   use '-', run 'engine install': mysqldump can give up when it has
                                   to wait for the download. Give Windows PowerShell 5 a file:
                                   its pipes turn accented letters into "?"%s
  --db <name>                      Name of the database (default: app)
  --port <0|1024-65535>            Port on 127.0.0.1 (default: 0, a free one from 23100 to 23999)
  --buffer-pool <size>             InnoDB buffer pool, 16M to 64G (default: 64M). The server
                                   itself needs some more memory
  --cpus <N>                       Use only N processors (Windows and Linux; default: 0, all)
  --min-free-ram <size>            Don't start with less free memory than this, such as 2G or
                                   2048M (default: 0, any)
  --sql-mode <mode>                sql_mode of the server; 'default' is what it has by itself
  --timezone <zone>                SYSTEM or an offset such as +02:00 (default: +00:00)
  --lower-case-table-names <0|1|2> The server setting of this name
  --boot-timeout <duration>        How long to wait until the server is ready (default: 2m)%s
  --offline                        Don't download anything
  --role <rw|ro|admin>             Account that <cmd> connects with (default: rw)
  --sandbox-status-file <F.json>   Write the exit codes of %s and of <cmd> into this file
`, cfg.cmdName(), evidence, scan, cfg.cmdName())
}

type runStatusPayload struct {
	SchemaVersion int  `json:"schema_version"`
	SandboxExit   int  `json:"sandbox_exit"`
	CmdStarted    bool `json:"cmd_started"`
	CmdExit       int  `json:"cmd_exit"`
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
	status.SchemaVersion = sandbox.OutputVersion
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
	fmt.Fprintf(plainTextWriter{cfg.Stderr}, "%s: setup failed (code %d): %s\n", cfg.cmdName(), code, err.Error())
	if werr := writeRunStatusFile(statusFile, runStatusPayload{
		SandboxExit: code,
		CmdStarted:  false,
		CmdExit:     0,
	}); werr != nil {
		reportError(cfg, werr)
	}
	return exitNoCommand
}

func runEphemeralCommand(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("run")
	var (
		f          upFlagValues
		role       string
		statusFile string
	)
	bindUpFlags(fs, &f, false, cfg)
	fs.StringVar(&role, "role", string(sandbox.RoleRW), "role: rw, ro, or admin")
	fs.StringVar(&statusFile, "sandbox-status-file", "", "path to write atomic sandbox/command exit status JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printRunUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	if err != nil {
		hint := fmt.Sprintf("'%s help run' lists the flags", cfg.cmdName())
		return failRunSetup(cfg, statusFile, sandbox.NewExitErrorWithHint(sandbox.ExitUsage, err.Error(), hint, nil))
	}
	if len(parsed.positionals) > 0 || !parsed.hasDashDash || len(parsed.afterDashDash) == 0 {
		usageErr := sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"run requires '-- <cmd> [args...]'",
			fmt.Sprintf("usage: %s run [flags] -- <cmd> [args...]", cfg.cmdName()),
			nil,
		)
		return failRunSetup(cfg, statusFile, usageErr)
	}
	if err := validateRunStatusFilePath(statusFile); err != nil {
		return reportError(cfg, err)
	}
	if err := notEmpty(parsed, "from", f.from); err != nil {
		return failRunSetup(cfg, statusFile, err)
	}
	if err := f.parseValues(); err != nil {
		return failRunSetup(cfg, statusFile, err)
	}
	if err := f.checkSQLMode(parsed); err != nil {
		return failRunSetup(cfg, statusFile, err)
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return failRunSetup(cfg, statusFile, err)
	}

	upOpts := f.toUpOptions(parsed, cfg)
	upOpts.Ephemeral = true

	runOpts := manager.RunOptions{
		UpOptions: upOpts,
		Role:      sandbox.Role(strings.ToLower(strings.TrimSpace(role))),
	}

	var (
		cmdStarted bool
		cmdExit    int
		cmdStartEr error
	)

	childArgs := parsed.afterDashDash
	runErr := mgr.RunEphemeral(ctx, runOpts, func(res manager.UpResult, envOverrides []string) error {
		printWarnings(cfg, res)
		child := exec.Command(childArgs[0], childArgs[1:]...)
		child.Env = manager.MergeChildEnv(os.Environ(), envOverrides)
		child.Stdin = cfg.Stdin
		child.Stdout = cfg.Stdout
		child.Stderr = cfg.Stderr

		cmdStarted, cmdExit, cmdStartEr = runChild(ctx, child, false)
		return nil
	})

	if !cmdStarted {
		if cmdStartEr != nil {
			fmt.Fprintf(cfg.Stderr, "%s: run the command %q: %v\n", cfg.cmdName(), childArgs[0], cmdStartEr)
			if werr := writeRunStatusFile(statusFile, runStatusPayload{
				SandboxExit: sandbox.ExitOK,
				CmdStarted:  false,
				CmdExit:     cmdExit,
			}); werr != nil {
				return reportError(cfg, werr)
			}
			return cmdExit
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
		fmt.Fprintf(plainTextWriter{cfg.Stderr}, "%s: sandbox error (code %d): %v\n", cfg.cmdName(), sandboxExit, runErr)
	}

	if werr := writeRunStatusFile(statusFile, runStatusPayload{
		SandboxExit: sandboxExit,
		CmdStarted:  true,
		CmdExit:     cmdExit,
	}); werr != nil {
		return reportError(cfg, werr)
	}
	return cmdExit
}

// --- rm ---

func printRemoveUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s rm <name> [flags]

Delete a sandbox and all of its snapshots.

Flags:
  --force  Stop the sandbox first if it runs, and delete it although its files are damaged
  --json   Print JSON
`, cfg.cmdName())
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
			SchemaVersion int      `json:"schema_version"`
			Removed       []string `json:"removed"`
		}{
			SchemaVersion: sandbox.OutputVersion,
			Removed:       []string{name},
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

Delete left-overs of interrupted commands: temporary folders, half-installed
servers, unfinished downloads older than a day and the data of killed 'run'
commands. Also stop servers that nothing watches any more, and finish or undo
interrupted snapshot restores. Named sandboxes are only deleted with --older-than.

Flags:
  --older-than <duration>  Also delete named sandboxes that are stopped and were not used for this long, e.g. 30d
  --force                  With --older-than: also those that have snapshots
  --dry-run                Only show what would be done
  --json                   Print JSON
`, cfg.cmdName())
}

func runPrune(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("prune")
	var (
		olderThanStr string
		force        bool
		dryRun       bool
		jsonOut      bool
	)
	fs.StringVar(&olderThanStr, "older-than", "", "also remove named sandboxes unused for this long")
	fs.BoolVar(&force, "force", false, "with --older-than, also remove sandboxes that have snapshots")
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
	ageGiven := false
	fs.Visit(func(f *flag.Flag) { ageGiven = ageGiven || f.Name == "older-than" })
	if ageGiven && olderThan <= 0 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("invalid --older-than %q: must be more than zero", olderThanStr),
			"leave --older-than out to keep all named sandboxes",
			nil,
		))
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	// After a failure the result still has everything else that was done.
	res, pruneErr := mgr.Prune(ctx, manager.PruneOptions{
		OlderThan: olderThan,
		Force:     force,
		DryRun:    dryRun,
	})

	if jsonOut {
		payload := struct {
			SchemaVersion int                 `json:"schema_version"`
			DryRun        bool                `json:"dry_run"`
			Items         []manager.PruneItem `json:"items"`
			InUse         []string            `json:"in_use"`
			FreedNames    []string            `json:"freed_names"`
			FreedPorts    int                 `json:"freed_ports"`
		}{
			SchemaVersion: sandbox.OutputVersion,
			DryRun:        res.DryRun,
			Items:         notNil(res.Items),
			InUse:         notNil(res.SkippedLocked),
			FreedNames:    notNil(res.PrunedDanglingNames),
			FreedPorts:    res.PrunedPortCount,
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return reportError(cfg, pruneErr)
	}

	tw := tabwriter.NewWriter(cfg.Stdout, 0, 4, 2, ' ', 0)
	for _, item := range res.Items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", item.Action, item.Name, formatAge(item.AgeSeconds), manager.FormatSize(item.Bytes), item.Reason)
	}
	_ = tw.Flush()

	prefix := "Done"
	if res.DryRun {
		prefix = "Would be done"
	}
	fmt.Fprintf(cfg.Stdout, "%s: %d restore(s) finished or undone, %d server(s) stopped, %d folder(s) and %d sandbox(es) deleted, %d name(s) and %d port(s) freed\n",
		prefix,
		len(res.ReconciledIntents),
		len(res.StoppedOrphans),
		len(res.CleanedOrphanDirs),
		len(res.RemovedInstances),
		len(res.PrunedDanglingNames),
		res.PrunedPortCount,
	)
	if len(res.SkippedLocked) > 0 {
		fmt.Fprintf(cfg.Stdout, "Skipped %d sandbox(es) that are in use.\n", len(res.SkippedLocked))
	}
	return reportError(cfg, pruneErr)
}

func formatAge(seconds int64) string {
	switch {
	case seconds >= 24*60*60:
		return fmt.Sprintf("%dd", seconds/(24*60*60))
	case seconds >= 60*60:
		return fmt.Sprintf("%dh", seconds/(60*60))
	case seconds >= 60:
		return fmt.Sprintf("%dm", seconds/60)
	default:
		return fmt.Sprintf("%ds", seconds)
	}
}
