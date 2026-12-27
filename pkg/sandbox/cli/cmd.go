// Package cli implements the command-line interface for dbbox and embedders
// that mount local MySQL and MariaDB sandboxes under a host CLI.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/manager"
)

// Config configures a CLI invocation of Run. Both standalone cmd/dbbox and
// embedders (such as a parent CLI dispatching "<app> sandbox ...") construct
// Config and invoke Run.
type Config struct {
	AppName        string
	Version        string
	SandboxOptions sandbox.Options
	SelfUpdate     *SelfUpdateConfig
	ManagerFactory func(opts sandbox.Options) (*manager.Manager, error)
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
	Getenv         func(string) string
	Getwd          func() (string, error)

	cmdPrefix        string
	viaSandboxPrefix bool
}

func (c Config) selfUpdateEnabled() bool {
	return c.SelfUpdate != nil && !c.viaSandboxPrefix
}

func (c Config) cmdName() string {
	if strings.TrimSpace(c.cmdPrefix) != "" {
		return c.cmdPrefix
	}
	if strings.TrimSpace(c.AppName) != "" {
		return strings.TrimSpace(c.AppName)
	}
	return "dbbox"
}

func (c Config) normalize() Config {
	c.AppName = strings.TrimSpace(c.AppName)
	if c.AppName == "" {
		c.AppName = "dbbox"
	}
	c.Version = strings.TrimSpace(c.Version)
	if c.Version == "" {
		c.Version = sandbox.Version
	}
	if c.ManagerFactory == nil {
		c.ManagerFactory = manager.New
	}
	if c.Stdin == nil {
		c.Stdin = os.Stdin
	}
	if c.Stdout == nil {
		c.Stdout = os.Stdout
	}
	if c.Stderr == nil {
		c.Stderr = os.Stderr
	}
	if c.Getenv == nil {
		c.Getenv = os.Getenv
	}
	if c.Getwd == nil {
		c.Getwd = os.Getwd
	}
	return c
}

// Run executes a CLI command, writing human-readable or --json output to
// cfg.Stdout and structured errors/hints to cfg.Stderr, and returns the
// process exit code.
func Run(ctx context.Context, args []string, cfg Config) int {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg = cfg.normalize()

	// Support transparent "sandbox <subcmd>" prefix dispatch for embedders
	// while keeping top-level aliases ("up", "down", "snap", ...) identical.
	viaSandboxPrefix := len(args) > 0 && args[0] == "sandbox"
	cfg.viaSandboxPrefix = viaSandboxPrefix
	if viaSandboxPrefix {
		args = args[1:]
	}
	if len(cfg.SandboxOptions.SelfCmd) == 0 && (viaSandboxPrefix || cfg.AppName != "dbbox") {
		cfg.SandboxOptions.SelfCmd = []string{"sandbox", "__supervise"}
	}
	if viaSandboxPrefix {
		cfg.cmdPrefix = cfg.AppName + " sandbox"
	} else {
		cfg.cmdPrefix = cfg.AppName
	}

	if len(args) == 0 {
		printRootUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}

	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "version", "--version", "-v":
		return runVersion(rest, cfg)
	case "help", "--help", "-h":
		return runHelp(rest, cfg)
	case "__supervise", "__sandbox-supervise":
		return runHiddenSupervise(ctx, rest, cfg)
	case "__watch", "__sandbox-watch":
		return runHiddenWatch(ctx, rest, cfg)
	case "up":
		return runUp(ctx, rest, cfg)
	case "down":
		return runDown(ctx, rest, cfg)
	case "ls":
		return runList(ctx, rest, cfg)
	case "inspect":
		return runInspect(ctx, rest, cfg)
	case "dsn":
		return runDSN(ctx, rest, cfg)
	case "sql":
		return runSQL(ctx, rest, cfg)
	case "exec":
		return runExec(ctx, rest, cfg)
	case "run":
		return runEphemeralCommand(ctx, rest, cfg)
	case "logs":
		return runLogs(ctx, rest, cfg)
	case "rm":
		return runRemove(ctx, rest, cfg)
	case "prune":
		return runPrune(ctx, rest, cfg)
	case "snap":
		return runSnap(ctx, rest, cfg)
	case "engine":
		return runEngine(ctx, rest, cfg)
	case "update", "self-update":
		return runUpdate(ctx, rest, cfg)
	default:
		err := sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("unknown command %q", cmd),
			fmt.Sprintf("run '%s help' to list available commands", cfg.cmdName()),
			nil,
		)
		return reportError(cfg, err)
	}
}

func newManager(cfg Config) (*manager.Manager, error) {
	mgr, err := cfg.ManagerFactory(cfg.SandboxOptions)
	if err != nil {
		return nil, err
	}
	if mgr == nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "sandbox manager factory returned nil", nil)
	}
	return mgr, nil
}

func reportError(cfg Config, err error) int {
	if err == nil {
		return sandbox.ExitOK
	}
	code := sandbox.ExitCode(err)
	var ee *sandbox.ExitError
	if errors.As(err, &ee) {
		msg := ee.Msg
		if msg == "" && ee.Err != nil {
			msg = ee.Err.Error()
		} else if ee.Err != nil && ee.Msg != "" {
			msg = fmt.Sprintf("%s: %v", ee.Msg, ee.Err)
		}
		fmt.Fprintf(cfg.Stderr, "%s: %s\n", cfg.cmdName(), msg)
		if strings.TrimSpace(ee.Hint) != "" {
			fmt.Fprintf(cfg.Stderr, "hint: %s\n", ee.Hint)
		}
		return code
	}
	fmt.Fprintf(cfg.Stderr, "%s: %v\n", cfg.cmdName(), err)
	return code
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "encode JSON output", err)
	}
	return nil
}

func runVersion(args []string, cfg Config) int {
	fs := newFlagSet("version")
	var jsonOut bool
	fs.BoolVar(&jsonOut, "json", false, "output version in JSON format")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(cfg.Stdout, "Usage: %s version [--json]\n", cfg.AppName)
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if len(parsed.positionals) > 0 || parsed.hasDashDash {
		return reportError(cfg, sandbox.NewExitError(sandbox.ExitUsage, "version takes no positional arguments", nil))
	}
	if jsonOut {
		payload := struct {
			SchemaVersion int    `json:"schema_version"`
			App           string `json:"app"`
			Version       string `json:"version"`
		}{
			SchemaVersion: sandbox.StateSchemaVersion,
			App:           cfg.AppName,
			Version:       cfg.Version,
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}
	fmt.Fprintf(cfg.Stdout, "%s %s\n", cfg.AppName, cfg.Version)
	return sandbox.ExitOK
}

func runHelp(args []string, cfg Config) int {
	if len(args) == 0 {
		printRootUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	topic := args[0]
	if topic == "sandbox" && len(args) > 1 {
		topic = args[1]
	}
	switch topic {
	case "up":
		printUpUsage(cfg.Stdout, cfg)
	case "down":
		printDownUsage(cfg.Stdout, cfg)
	case "ls":
		printListUsage(cfg.Stdout, cfg)
	case "inspect":
		printInspectUsage(cfg.Stdout, cfg)
	case "dsn":
		printDSNUsage(cfg.Stdout, cfg)
	case "sql":
		printSQLUsage(cfg.Stdout, cfg)
	case "exec":
		printExecUsage(cfg.Stdout, cfg)
	case "run":
		printRunUsage(cfg.Stdout, cfg)
	case "logs":
		printLogsUsage(cfg.Stdout, cfg)
	case "rm":
		printRemoveUsage(cfg.Stdout, cfg)
	case "prune":
		printPruneUsage(cfg.Stdout, cfg)
	case "snap":
		printSnapUsage(cfg.Stdout, cfg)
	case "engine":
		printEngineUsage(cfg.Stdout, cfg)
	case "update", "self-update":
		if !cfg.selfUpdateEnabled() {
			return reportError(cfg, sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				fmt.Sprintf("unknown help topic %q", topic),
				fmt.Sprintf("run '%s help' to list available commands", cfg.cmdName()),
				nil,
			))
		}
		printUpdateUsage(cfg.Stdout, cfg)
	case "version":
		fmt.Fprintf(cfg.Stdout, "Usage: %s version [--json]\n", cfg.AppName)
	default:
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("unknown help topic %q", topic),
			fmt.Sprintf("run '%s help' to list available commands", cfg.cmdName()),
			nil,
		))
	}
	return sandbox.ExitOK
}

func printRootUsage(w io.Writer, cfg Config) {
	updateLine := ""
	if cfg.selfUpdateEnabled() {
		updateLine = "  update    Check for or install the latest release from GitHub\n"
	}
	fmt.Fprintf(w, `%s %s — Docker-less local MySQL & MariaDB sandboxes

Usage:
  %s <command> [flags] [args...]
  %s sandbox <command> [flags] [args...]

Lifecycle Commands:
  up        Create, start, or attach to a local database sandbox
  down      Stop one or all sandboxes (optionally removing state)
  ls        List registered sandboxes
  inspect   Show detailed metadata and snapshots for a sandbox
  rm        Remove a stopped sandbox (or running with --force)
  prune     Reconcile intents and garbage-collect stale sandboxes/state

Connect & Execute Commands:
  dsn       Print connection string (redacted by default; --with-password to reveal)
  sql       Run the bundled mysql/mariadb client against a sandbox
  exec      Execute a command with sandbox connection env vars injected
  run       Boot an ephemeral sandbox, run a command, and tear down cleanly
  logs      View server, supervisor, or dump-load logs

Snapshots & Engine Cache:
  snap      Manage quiesced CoW snapshots (save, restore, ls, rm)
  engine    Manage verified local engine binaries (install, ls, verify, rm)

Meta Commands:
%s  version   Print CLI version
  help      Show help for a command

Run '%s help <command>' or '%s <command> --help' for command-specific flags.
`, cfg.AppName, cfg.Version, cfg.AppName, cfg.AppName, updateLine, cfg.AppName, cfg.AppName)
}

// --- Flag Parsing Helpers ---

type parsedArgs struct {
	positionals   []string
	afterDashDash []string
	hasDashDash   bool
	visited       map[string]bool
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

type boolFlag interface {
	IsBoolFlag() bool
}

// parseInterspersedFlags parses flags appearing before or after positional
// arguments while stopping flag parsing cleanly at literal "--".
func parseInterspersedFlags(fs *flag.FlagSet, args []string) (parsedArgs, error) {
	out := parsedArgs{
		visited: make(map[string]bool),
	}

	cur := args
	for len(cur) > 0 {
		tok := cur[0]
		if tok == "--" {
			out.hasDashDash = true
			out.afterDashDash = append([]string(nil), cur[1:]...)
			break
		}
		if tok == "-h" || tok == "--help" || tok == "-help" {
			return out, flag.ErrHelp
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			out.positionals = append(out.positionals, tok)
			cur = cur[1:]
			continue
		}

		// Parse one flag token (and its value if non-bool and not "=val").
		numMinuses := 1
		if len(tok) >= 2 && tok[1] == '-' {
			numMinuses++
		}
		namePart := tok[numMinuses:]
		if len(namePart) == 0 || namePart[0] == '-' || namePart[0] == '=' {
			return out, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("bad flag syntax: %s", tok), nil)
		}

		hasEq := false
		flagName := namePart
		if idx := strings.IndexByte(namePart, '='); idx >= 0 {
			flagName = namePart[:idx]
			hasEq = true
		}

		f := fs.Lookup(flagName)
		if f == nil {
			return out, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("unknown flag: %s", tok), nil)
		}

		isBool := false
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			isBool = true
		}

		var chunk []string
		if hasEq || isBool {
			chunk = cur[:1]
			cur = cur[1:]
		} else {
			if len(cur) < 2 {
				return out, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("flag needs an argument: %s", tok), nil)
			}
			chunk = cur[:2]
			cur = cur[2:]
		}

		if err := fs.Parse(chunk); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return out, flag.ErrHelp
			}
			return out, sandbox.NewExitError(sandbox.ExitUsage, err.Error(), nil)
		}
	}

	fs.Visit(func(fl *flag.Flag) {
		out.visited[fl.Name] = true
	})
	return out, nil
}

// optionalIntFlag tracks whether an integer flag was explicitly supplied on
// the command line so callers can distinguish omitted vs explicit 0.
type optionalIntFlag struct {
	set bool
	val int
}

func (f *optionalIntFlag) String() string {
	if !f.set {
		return ""
	}
	return strconv.Itoa(f.val)
}

func (f *optionalIntFlag) Set(s string) error {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return fmt.Errorf("invalid integer value %q", s)
	}
	f.val = v
	f.set = true
	return nil
}

func (f *optionalIntFlag) Ptr() *int {
	if !f.set {
		return nil
	}
	v := f.val
	return &v
}

// parseDurationWithDays parses non-negative durations supporting Go syntax
// (e.g. "30m", "24h", "0s") plus day suffixes (e.g. "7d", "1d12h").
func parseDurationWithDays(flagName, raw string) (time.Duration, error) {
	const hint = "use non-negative duration syntax such as 0s, 30m, 24h, or 7d"
	s := strings.TrimSpace(raw)
	if s == "" || s == "0" {
		return 0, nil
	}
	if strings.HasPrefix(s, "-") {
		return 0, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("invalid %s duration %q: must be non-negative", flagName, raw),
			hint,
			nil,
		)
	}
	if strings.HasPrefix(s, "+") {
		s = s[1:]
	}

	if idx := strings.IndexByte(s, 'd'); idx >= 0 {
		dayPart := s[:idx]
		remPart := s[idx+1:]
		if dayPart == "" || strings.ContainsAny(dayPart, "+-") {
			return 0, sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				fmt.Sprintf("invalid %s duration %q", flagName, raw),
				hint,
				nil,
			)
		}
		days, err := strconv.ParseInt(dayPart, 10, 64)
		if err != nil || days < 0 {
			return 0, sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				fmt.Sprintf("invalid %s duration %q", flagName, raw),
				hint,
				err,
			)
		}
		const maxDays = math.MaxInt64 / int64(24*time.Hour)
		if days > maxDays {
			return 0, sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				fmt.Sprintf("invalid %s duration %q: overflow", flagName, raw),
				hint,
				nil,
			)
		}
		total := time.Duration(days) * 24 * time.Hour
		if remPart != "" {
			if strings.HasPrefix(remPart, "+") || strings.HasPrefix(remPart, "-") {
				return 0, sandbox.NewExitErrorWithHint(
					sandbox.ExitUsage,
					fmt.Sprintf("invalid %s duration %q", flagName, raw),
					hint,
					nil,
				)
			}
			rem, err := time.ParseDuration(remPart)
			if err != nil || rem < 0 {
				return 0, sandbox.NewExitErrorWithHint(
					sandbox.ExitUsage,
					fmt.Sprintf("invalid %s duration %q", flagName, raw),
					hint,
					err,
				)
			}
			if int64(rem) > math.MaxInt64-int64(total) {
				return 0, sandbox.NewExitErrorWithHint(
					sandbox.ExitUsage,
					fmt.Sprintf("invalid %s duration %q: overflow", flagName, raw),
					hint,
					nil,
				)
			}
			total += rem
		}
		return total, nil
	}

	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("invalid %s duration %q", flagName, raw),
			hint,
			err,
		)
	}
	if d < 0 {
		return 0, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("invalid %s duration %q: must be non-negative", flagName, raw),
			hint,
			nil,
		)
	}
	return d, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func isTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
