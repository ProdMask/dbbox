// Package cli implements the command-line interface for dbbox and embedders
// that mount local MySQL and MariaDB sandboxes under a host CLI.
package cli

import (
	"bytes"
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

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/manager"
)

// Config configures a CLI invocation of Run.
type Config struct {
	Command        string // as the user types it, e.g. "dbbox" or "myapp db"
	Version        string
	SandboxOptions sandbox.Options
	SelfUpdate     *SelfUpdateConfig
	ManagerFactory func(opts sandbox.Options) (*manager.Manager, error)
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
	Getenv         func(string) string
	Getwd          func() (string, error)

	// runsCommand is set for commands that end with the exit code of another program.
	runsCommand bool
}

func (c Config) selfUpdateEnabled() bool {
	return c.SelfUpdate != nil
}

func (c Config) cmdName() string {
	return firstNonEmpty(strings.TrimSpace(c.Command), "dbbox")
}

// hasGate reports whether the program checks dumps before they are loaded. Only
// then there are flags and output about that check.
func (c Config) hasGate() bool {
	return c.SandboxOptions.LoadGate != nil
}

func (c Config) normalize() Config {
	c.Command = c.cmdName()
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

	if len(args) == 0 {
		printRootUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}

	cmd := args[0]
	rest := args[1:]
	cfg.runsCommand = cmd == "run" || cmd == "exec" || cmd == "sql"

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
	if cfg.SandboxOptions.Progress == nil {
		cfg.SandboxOptions.Progress = cfg.Stderr
	}
	mgr, err := cfg.ManagerFactory(cfg.SandboxOptions)
	if err != nil {
		return nil, err
	}
	if mgr == nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "sandbox manager factory returned nil", nil)
	}
	if mgr.Warn == nil {
		mgr.Warn = cfg.warn
	}
	return mgr, nil
}

func (c Config) warn(msg string) {
	fmt.Fprintf(plainTextWriter{c.Stderr}, "warning: %s\n", msg)
}

// reportError prints err and returns the exit code of dbbox.
func reportError(cfg Config, err error) int {
	if err == nil {
		return sandbox.ExitOK
	}
	code := sandbox.ExitCode(err)
	ownCode := ""
	if cfg.runsCommand {
		ownCode = fmt.Sprintf(" (code %d)", code)
		code = exitNoCommand
	}
	var ee *sandbox.ExitError
	if errors.As(err, &ee) {
		msg := ee.Msg
		if msg == "" && ee.Err != nil {
			msg = ee.Err.Error()
		} else if ee.Err != nil && ee.Msg != "" {
			msg = fmt.Sprintf("%s: %v", ee.Msg, ee.Err)
		}
		w := plainTextWriter{cfg.Stderr}
		fmt.Fprintf(w, "%s: %s%s\n", cfg.cmdName(), msg, ownCode)
		if strings.TrimSpace(ee.Hint) != "" {
			fmt.Fprintf(w, "hint: %s\n", ee.Hint)
		}
		return code
	}
	fmt.Fprintf(plainTextWriter{cfg.Stderr}, "%s: %v%s\n", cfg.cmdName(), err, ownCode)
	return code
}

// plainTextWriter replaces control characters. A dump can put any text into the
// messages of the server, also what clears the screen or fakes a prompt.
type plainTextWriter struct{ w io.Writer }

func (p plainTextWriter) Write(b []byte) (int, error) {
	out := bytes.Clone(b)
	for i, c := range out {
		if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7f {
			out[i] = '?'
		}
	}
	return p.w.Write(out)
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
		printVersionUsage(cfg.Stdout, cfg)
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
			SchemaVersion: sandbox.OutputVersion,
			App:           cfg.Command,
			Version:       cfg.Version,
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}
	fmt.Fprintf(cfg.Stdout, "%s %s\n", cfg.Command, cfg.Version)
	return sandbox.ExitOK
}

func printVersionUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s version [flags]

Print the version.

Flags:
  --json  Print JSON
`, cfg.cmdName())
}

func runHelp(args []string, cfg Config) int {
	if len(args) == 0 {
		printRootUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	topic := args[0]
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
		if len(args) > 1 {
			return runSnap(context.Background(), []string{args[1], "--help"}, cfg)
		}
		printSnapUsage(cfg.Stdout, cfg)
	case "engine":
		if len(args) > 1 {
			return runEngine(context.Background(), []string{args[1], "--help"}, cfg)
		}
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
		printVersionUsage(cfg.Stdout, cfg)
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
		updateLine = "  update    Check for a newer release or install it\n"
	}
	fmt.Fprintf(w, `%s %s - local MySQL and MariaDB servers without Docker

Usage:
  %s <command> [flags] [args...]

Sandboxes:
  up        Create a sandbox, or start one that is stopped
  down      Stop one sandbox or all, --rm also deletes them
  ls        List all sandboxes
  inspect   Show the settings, the state and the snapshots of a sandbox
  rm        Delete a sandbox and its snapshots
  prune     Delete left-overs of interrupted commands

Connect:
  dsn       Print the connection string of a sandbox
  sql       Open the mysql or mariadb client, or run SQL
  exec      Run a command that finds the sandbox in its environment
  run       Run a command against a temporary sandbox
  logs      Show the logs of a sandbox

Snapshots and servers:
  snap      Save and restore copies of the data
  engine    Download, list, check and delete database servers

Other:
%s  version   Print the version
  help      Show the help of a command

Run '%s help <command>' for the flags of a command.
`, cfg.Command, cfg.Version, cfg.Command, updateLine, cfg.Command)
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
		// down "$NAME" --rm with an unset variable must not fall back to the
		// sandbox of the current folder.
		if strings.TrimSpace(tok) == "" {
			return out, sandbox.NewExitErrorWithHint(sandbox.ExitUsage, "empty argument where a name is expected", "is a variable in your command not set?", nil)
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
