package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
	"github.com/ProdMask/dbbox/internal/sandbox/manager"
	"github.com/ProdMask/dbbox/internal/sandbox/snapshot"
	"github.com/ProdMask/dbbox/internal/sandbox/supervisor"
)

// --- snap ---

// subcommandHelp has the help of each subcommand of snap and engine, from its
// arguments on.
var subcommandHelp = map[string]string{
	"snap save": `<name> <snap-name> [flags]

Save a copy of the data of a sandbox under a name. If the server runs, it is
stopped and started again, open connections drop.

Flags:
  --note <text>     A remark that 'snap ls' shows
  --force           Replace a snapshot that has this name
  --fast-shutdown   Stop the server faster; InnoDB leaves some background work for later
  --full-checksums  Store a checksum of every file for 'snap restore --verify'
  --json            Print JSON
`,
	"snap restore": `<name> <snap-name> [flags]

Go back to a snapshot. What was changed since then is lost. If the server runs,
it is stopped and started again, open connections drop.

Flags:
  --verify  First compare every file with its checksum; needs 'snap save --full-checksums'
  --json    Print JSON
`,
	"snap ls": `<name> [flags]

List the snapshots of a sandbox.

Flags:
  --json  Print JSON
`,
	"snap rm": `<name> <snap-name> [flags]

Delete a snapshot.

Flags:
  --json  Print JSON
`,
	"engine install": `<spec> [flags]

Download a database server into the cache, so that 'up' and 'run' need no
network later. <spec> is mysql@8.4, mysql@8.0, mariadb@11.8 or mariadb@10.11.

Flags:
  --json  Print JSON
`,
	"engine ls": `[flags]

List the downloaded servers.

Flags:
  --available  List the servers that can be downloaded for each system
  --json       Print JSON
`,
	"engine verify": `[<spec>] [flags]

Compare the files of the downloaded servers, or of one, with the checksums that
were stored when they were installed.

Flags:
  --json  Print JSON
`,
	"engine rm": `<spec> [flags]

Delete a downloaded server, with mysql@8.4 every downloaded 8.4.

Flags:
  --force            Also when sandboxes use it. They start with a later version of the same
                     series if there is one, otherwise only when it is installed again
  --prune-templates  Also delete the prepared data folders for this server
  --json             Print JSON
`,
}

func printSubcommandUsage(w io.Writer, cfg Config, command string) {
	fmt.Fprintf(w, "Usage: %s %s %s", cfg.cmdName(), command, subcommandHelp[command])
}

func printSnapUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s snap <subcommand> [flags]

Save and restore copies of the data. The server is stopped and started again,
open connections drop.

Subcommands:
  save <name> <snap-name>     Save the data of a sandbox under a name
  restore <name> <snap-name>  Go back to a snapshot
  ls <name>                   List the snapshots of a sandbox
  rm <name> <snap-name>       Delete a snapshot

Run '%s help snap <subcommand>' for the flags of a subcommand.
`, cfg.cmdName(), cfg.cmdName())
}

func runSnap(ctx context.Context, args []string, cfg Config) int {
	if len(args) == 0 {
		printSnapUsage(cfg.Stderr, cfg)
		return sandbox.ExitUsage
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "help", "--help", "-h":
		printSnapUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	case "save":
		return runSnapSave(ctx, rest, cfg)
	case "restore":
		return runSnapRestore(ctx, rest, cfg)
	case "ls":
		return runSnapList(ctx, rest, cfg)
	case "rm":
		return runSnapRemove(ctx, rest, cfg)
	default:
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("unknown snap subcommand %q", sub),
			fmt.Sprintf("use one of: save, restore, ls, rm (run '%s snap --help')", cfg.cmdName()),
			nil,
		))
	}
}

func runSnapSave(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("snap save")
	var (
		note          string
		fastShutdown  bool
		fullChecksums bool
		force         bool
		jsonOut       bool
	)
	fs.StringVar(&note, "note", "", "optional snapshot annotation")
	fs.BoolVar(&fastShutdown, "fast-shutdown", false, "skip the slow InnoDB flush")
	fs.BoolVar(&fullChecksums, "full-checksums", false, "compute SHA-256 checksums for every file in snapshot")
	fs.BoolVar(&force, "force", false, "overwrite existing snapshot atomically")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printSubcommandUsage(cfg.Stdout, cfg, "snap save")
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) != 2 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"snap save requires <name> and <snap-name>",
			fmt.Sprintf("usage: %s snap save <name> <snap-name> [flags]", cfg.cmdName()),
			nil,
		))
	}

	instName, snapName := parsed.positionals[0], parsed.positionals[1]
	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	res, err := mgr.SnapSave(ctx, instName, snapshot.SaveOptions{
		Name:         snapName,
		Note:         note,
		FastShutdown: fastShutdown,
		VerifyFull:   fullChecksums,
		Force:        force,
	})
	if err != nil {
		return reportError(cfg, err)
	}

	if jsonOut {
		return reportError(cfg, writeSnapshotJSON(cfg.Stdout, instName, res.Meta, res.CloneStats, res.WasRunning, res.Restarted))
	}

	fmt.Fprintf(cfg.Stdout, "Saved snapshot %q for sandbox %s (%d files, %d bytes, %s)\n",
		res.Meta.Name, instName, res.Meta.FileCount, res.Meta.TotalBytes, copyMethodText(res.Meta.CoWBackend))
	return sandbox.ExitOK
}

func snapshotsOf(metas []sandbox.SnapshotMeta) []manager.Snapshot {
	out := make([]manager.Snapshot, 0, len(metas))
	for _, meta := range metas {
		out = append(out, manager.SnapshotOf(meta))
	}
	return out
}

// writeSnapshotJSON prints the result of "snap save" and "snap restore".
func writeSnapshotJSON(w io.Writer, name string, meta sandbox.SnapshotMeta, stats snapshot.CloneStats, wasRunning, restarted bool) error {
	return writeJSON(w, struct {
		SchemaVersion int              `json:"schema_version"`
		SandboxName   string           `json:"sandbox_name"`
		Snapshot      manager.Snapshot `json:"snapshot"`
		CopyMethod    string           `json:"copy_method"` // of this command
		DurationMS    int64            `json:"duration_ms"` // of the copying
		WasRunning    bool             `json:"was_running"`
		Restarted     bool             `json:"restarted"`
	}{sandbox.OutputVersion, name, manager.SnapshotOf(meta), stats.Backend, stats.Duration.Milliseconds(), wasRunning, restarted})
}

func runSnapRestore(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("snap restore")
	var (
		verify  bool
		jsonOut bool
	)
	fs.BoolVar(&verify, "verify", false, "verify full SHA-256 checksums for every file")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printSubcommandUsage(cfg.Stdout, cfg, "snap restore")
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) != 2 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"snap restore requires <name> and <snap-name>",
			fmt.Sprintf("usage: %s snap restore <name> <snap-name> [--verify] [--json]", cfg.cmdName()),
			nil,
		))
	}

	instName, snapName := parsed.positionals[0], parsed.positionals[1]
	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	res, err := mgr.SnapRestore(ctx, instName, snapshot.RestoreOptions{
		Name:       snapName,
		VerifyFull: verify,
	})
	if err != nil {
		return reportError(cfg, err)
	}

	if jsonOut {
		return reportError(cfg, writeSnapshotJSON(cfg.Stdout, instName, res.Meta, res.CloneStats, res.WasRunning, res.Restarted))
	}

	fmt.Fprintf(cfg.Stdout, "Restored snapshot %q into sandbox %s (%d files, %d bytes, %s)\n",
		res.Meta.Name, instName, res.Meta.FileCount, res.Meta.TotalBytes, copyMethodText(res.CloneStats.Backend))
	return sandbox.ExitOK
}

func runSnapList(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("snap ls")
	var jsonOut bool
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printSubcommandUsage(cfg.Stdout, cfg, "snap ls")
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) != 1 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"snap ls requires exactly one sandbox name",
			fmt.Sprintf("usage: %s snap ls <name> [--json]", cfg.cmdName()),
			nil,
		))
	}

	instName := parsed.positionals[0]
	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	snaps, err := mgr.SnapList(ctx, instName)
	if err != nil {
		return reportError(cfg, err)
	}

	if jsonOut {
		payload := struct {
			SchemaVersion int                `json:"schema_version"`
			SandboxName   string             `json:"sandbox_name"`
			Snapshots     []manager.Snapshot `json:"snapshots"`
		}{
			SchemaVersion: sandbox.OutputVersion,
			SandboxName:   instName,
			Snapshots:     snapshotsOf(snaps),
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	if len(snaps) == 0 {
		fmt.Fprintf(cfg.Stdout, "No snapshots found for sandbox %s.\n", instName)
		return sandbox.ExitOK
	}

	tw := tabwriter.NewWriter(cfg.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tENGINE\tFILES\tBYTES\tCOPY\tCREATED\tNOTE")
	for _, s := range snaps {
		fmt.Fprintf(tw, "%s\t%s@%s\t%d\t%d\t%s\t%s\t%s\n",
			s.Name, s.Engine, s.Version, s.FileCount, s.TotalBytes, copyMethodText(s.CoWBackend), s.CreatedAt.UTC().Format(time.RFC3339), s.Note)
	}
	_ = tw.Flush()
	return sandbox.ExitOK
}

func runSnapRemove(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("snap rm")
	var jsonOut bool
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printSubcommandUsage(cfg.Stdout, cfg, "snap rm")
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) != 2 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"snap rm requires <name> and <snap-name>",
			fmt.Sprintf("usage: %s snap rm <name> <snap-name> [--json]", cfg.cmdName()),
			nil,
		))
	}

	instName, snapName := parsed.positionals[0], parsed.positionals[1]
	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}
	if err := mgr.SnapRemove(ctx, instName, snapName); err != nil {
		return reportError(cfg, err)
	}

	if jsonOut {
		payload := struct {
			SchemaVersion int      `json:"schema_version"`
			SandboxName   string   `json:"sandbox_name"`
			Removed       []string `json:"removed"`
		}{
			SchemaVersion: sandbox.OutputVersion,
			SandboxName:   instName,
			Removed:       []string{snapName},
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	fmt.Fprintf(cfg.Stdout, "Removed snapshot %q from sandbox %s\n", snapName, instName)
	return sandbox.ExitOK
}

// --- engine ---

func printEngineUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s engine <subcommand> [flags]

Download, list, check and delete database servers.

Subcommands:
  install <spec>   Download a server, e.g. mysql@8.4
  ls               List the downloaded servers
  verify [<spec>]  Check the files of the downloaded servers
  rm <spec>        Delete a downloaded server

Run '%s help engine <subcommand>' for the flags of a subcommand.
`, cfg.cmdName(), cfg.cmdName())
}

func runEngine(ctx context.Context, args []string, cfg Config) int {
	if len(args) == 0 {
		printEngineUsage(cfg.Stderr, cfg)
		return sandbox.ExitUsage
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "help", "--help", "-h":
		printEngineUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	case "install":
		return runEngineInstall(ctx, rest, cfg)
	case "ls":
		return runEngineList(rest, cfg)
	case "verify":
		return runEngineVerify(ctx, rest, cfg)
	case "rm":
		return runEngineRemove(ctx, rest, cfg)
	default:
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("unknown engine subcommand %q", sub),
			fmt.Sprintf("use one of: install, ls, verify, rm (run '%s engine --help')", cfg.cmdName()),
			nil,
		))
	}
}

func runEngineInstall(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("engine install")
	var jsonOut bool
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printSubcommandUsage(cfg.Stdout, cfg, "engine install")
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) != 1 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"engine install requires exactly one engine spec (e.g. mysql@8.4)",
			fmt.Sprintf("usage: %s engine install <spec> [--json]", cfg.cmdName()),
			nil,
		))
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}
	resolved, err := mgr.EngineInstall(ctx, parsed.positionals[0])
	if err != nil {
		return reportError(cfg, err)
	}
	action := "present"
	if resolved.Source == "downloaded" {
		action = "installed"
	}

	if jsonOut {
		items, err := mgr.EngineList()
		if err != nil {
			return reportError(cfg, err)
		}
		items = slices.DeleteFunc(items, func(e engine.InstalledEngine) bool { return e.Key != resolved.CacheKey })
		payload := struct {
			SchemaVersion int              `json:"schema_version"`
			Action        string           `json:"action"`
			Installed     []manager.Engine `json:"installed"`
		}{
			SchemaVersion: sandbox.OutputVersion,
			Action:        action,
			Installed:     enginesOf(items),
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	if action == "present" {
		fmt.Fprintf(cfg.Stdout, "%s is installed already in %s\n", resolved.Spec, resolved.BaseDir)
	} else {
		fmt.Fprintf(cfg.Stdout, "Installed %s in %s\n", resolved.Spec, resolved.BaseDir)
	}
	return sandbox.ExitOK
}

func enginesOf(items []engine.InstalledEngine) []manager.Engine {
	out := make([]manager.Engine, 0, len(items))
	for _, item := range items {
		out = append(out, manager.EngineOf(item))
	}
	return out
}

type availablePlatformJSON struct {
	Platform   string `json:"platform"`
	Version    string `json:"version"`
	Format     string `json:"format,omitempty"`
	SizeBytes  int64  `json:"size_bytes,omitempty"`
	SystemOnly bool   `json:"system_only,omitempty"`
	Hint       string `json:"hint,omitempty"`
}

type availableSeriesJSON struct {
	Spec           string                  `json:"spec"`
	Engine         string                  `json:"engine"`
	Series         string                  `json:"series"`
	DefaultVersion string                  `json:"default_version"`
	Platforms      []availablePlatformJSON `json:"platforms"`
}

func runEngineList(args []string, cfg Config) int {
	fs := newFlagSet("engine ls")
	var (
		available bool
		jsonOut   bool
	)
	fs.BoolVar(&available, "available", false, "list available engine series from manifest")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printSubcommandUsage(cfg.Stdout, cfg, "engine ls")
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) > 0 {
		return reportError(cfg, sandbox.NewExitError(sandbox.ExitUsage, "engine ls takes no positional arguments", nil))
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	if available {
		manifest, err := mgr.EngineAvailable()
		if err != nil {
			return reportError(cfg, err)
		}
		seriesKeys := make([]string, 0, len(manifest.Engines))
		for k := range manifest.Engines {
			seriesKeys = append(seriesKeys, k)
		}
		sort.Strings(seriesKeys)

		out := make([]availableSeriesJSON, 0, len(seriesKeys))
		for _, k := range seriesKeys {
			s := manifest.Engines[k]
			platKeys := make([]string, 0, len(s.Platforms))
			for pk := range s.Platforms {
				platKeys = append(platKeys, pk)
			}
			sort.Strings(platKeys)

			plats := make([]availablePlatformJSON, 0, len(platKeys))
			for _, pk := range platKeys {
				e := s.Platforms[pk]
				ver := e.Version
				if ver == "" {
					ver = s.DefaultVersion
				}
				plats = append(plats, availablePlatformJSON{
					Platform:   pk,
					Version:    ver,
					Format:     e.Format,
					SizeBytes:  e.SizeBytes,
					SystemOnly: e.SystemOnly,
					Hint:       e.Remediation,
				})
			}
			out = append(out, availableSeriesJSON{
				Spec:           k,
				Engine:         s.Family,
				Series:         s.Series,
				DefaultVersion: s.DefaultVersion,
				Platforms:      plats,
			})
		}

		if jsonOut {
			payload := struct {
				SchemaVersion int                   `json:"schema_version"`
				UpdatedAt     string                `json:"updated_at,omitempty"`
				Available     []availableSeriesJSON `json:"available"`
			}{
				SchemaVersion: sandbox.OutputVersion,
				UpdatedAt:     manifest.UpdatedAt,
				Available:     out,
			}
			if err := writeJSON(cfg.Stdout, payload); err != nil {
				return reportError(cfg, err)
			}
			return sandbox.ExitOK
		}

		tw := tabwriter.NewWriter(cfg.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "SPEC\tVERSION\tPLATFORM\tSOURCE")
		for _, s := range out {
			for _, p := range s.Platforms {
				src := "download"
				if p.SystemOnly {
					src = "system/homebrew"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", s.Spec, p.Version, p.Platform, src)
			}
		}
		_ = tw.Flush()
		return sandbox.ExitOK
	}

	items, err := mgr.EngineList()
	if err != nil {
		return reportError(cfg, err)
	}

	if jsonOut {
		payload := struct {
			SchemaVersion int              `json:"schema_version"`
			Installed     []manager.Engine `json:"installed"`
		}{
			SchemaVersion: sandbox.OutputVersion,
			Installed:     enginesOf(items),
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	if len(items) == 0 {
		fmt.Fprintln(cfg.Stdout, "No cached engines installed.")
		return sandbox.ExitOK
	}

	tw := tabwriter.NewWriter(cfg.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ENGINE\tPLATFORM\tCOMPLETE\tFOLDER")
	for _, e := range enginesOf(items) {
		fmt.Fprintf(tw, "%s@%s\t%s\t%t\t%s\n", e.Engine, e.Version, e.Platform, e.Complete, e.EngineDir)
	}
	_ = tw.Flush()
	return sandbox.ExitOK
}

func runEngineVerify(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("engine verify")
	var jsonOut bool
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printSubcommandUsage(cfg.Stdout, cfg, "engine verify")
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) > 1 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"engine verify accepts at most one engine spec",
			fmt.Sprintf("usage: %s engine verify [<spec>] [--json]", cfg.cmdName()),
			nil,
		))
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	var (
		items     []engine.InstalledEngine
		verifyErr error
	)
	if len(parsed.positionals) == 1 {
		specArg := parsed.positionals[0]
		if strings.TrimSpace(specArg) == "" {
			return reportError(cfg, sandbox.NewExitError(sandbox.ExitUsage, "engine spec must not be empty", nil))
		}
		items, verifyErr = mgr.EngineVerifySpec(ctx, specArg)
	} else {
		items, verifyErr = mgr.EngineVerify(ctx)
	}
	if verifyErr != nil {
		return reportError(cfg, verifyErr)
	}

	if jsonOut {
		payload := struct {
			SchemaVersion int              `json:"schema_version"`
			Verified      []manager.Engine `json:"verified"`
		}{
			SchemaVersion: sandbox.OutputVersion,
			Verified:      enginesOf(items),
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	if len(items) == 0 {
		fmt.Fprintln(cfg.Stdout, "No cached engines to verify.")
		return sandbox.ExitOK
	}
	for _, e := range enginesOf(items) {
		fmt.Fprintf(cfg.Stdout, "OK %s@%s (%s)\n", e.Engine, e.Version, e.Platform)
	}
	return sandbox.ExitOK
}

func runEngineRemove(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("engine rm")
	var (
		pruneTemplates bool
		force          bool
		jsonOut        bool
	)
	fs.BoolVar(&force, "force", false, "remove the engine although sandboxes use it")
	fs.BoolVar(&pruneTemplates, "prune-templates", false, "also remove cached golden templates for this engine")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printSubcommandUsage(cfg.Stdout, cfg, "engine rm")
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) != 1 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"engine rm requires exactly one engine spec",
			fmt.Sprintf("usage: %s engine rm <spec> [--prune-templates] [--force] [--json]", cfg.cmdName()),
			nil,
		))
	}

	specStr := parsed.positionals[0]
	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}
	removed, err := mgr.EngineRemove(ctx, specStr, manager.EngineRemoveOptions{PruneTemplates: pruneTemplates, Force: force})
	if err != nil {
		for _, name := range removed { // the ones before it are gone
			fmt.Fprintf(cfg.Stderr, "Removed %s\n", name)
		}
		return reportError(cfg, err)
	}

	if jsonOut {
		payload := struct {
			SchemaVersion  int      `json:"schema_version"`
			Removed        []string `json:"removed"`
			PruneTemplates bool     `json:"prune_templates"`
		}{
			SchemaVersion:  sandbox.OutputVersion,
			Removed:        notNil(removed),
			PruneTemplates: pruneTemplates,
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	for _, name := range removed {
		fmt.Fprintf(cfg.Stdout, "Removed %s\n", name)
	}
	if len(removed) == 0 {
		fmt.Fprintf(cfg.Stdout, "Removed the prepared data folders for %s\n", specStr)
	}
	return sandbox.ExitOK
}

// --- Hidden internal supervision & watchdog commands ---

// newHiddenManager reads the arguments of a hidden command and opens the folders
// of the process that has started it.
func newHiddenManager(args []string, cfg Config) (mgr *manager.Manager, instanceID string, preferredPort int, err error) {
	instanceID, preferredPort, dirs, err := supervisor.ParseChildArgs(args)
	if err != nil {
		return nil, "", 0, err
	}
	opts := &cfg.SandboxOptions
	opts.StateDir = firstNonEmpty(dirs.StateDir, opts.StateDir)
	opts.CacheDir = firstNonEmpty(dirs.CacheDir, opts.CacheDir)
	opts.RuntimeDir = firstNonEmpty(dirs.RuntimeDir, opts.RuntimeDir)
	mgr, err = newManager(cfg)
	return mgr, instanceID, preferredPort, err
}

// runHiddenSupervise runs the detached per-instance supervisor loop. It MUST
// NOT emit any banner or non-JSON text to stdout because stdout is the
// readiness pipe consumed by the parent CLI.
func runHiddenSupervise(ctx context.Context, args []string, cfg Config) int {
	mgr, instanceID, preferredPort, err := newHiddenManager(args, cfg)
	if err != nil {
		return reportError(cfg, err)
	}
	if err := mgr.RunSupervisorLoop(ctx, instanceID, preferredPort); err != nil {
		return reportError(cfg, err)
	}
	return sandbox.ExitOK
}

// runHiddenWatch runs the watch-first ephemeral sidecar loop. Like
// __supervise, it MUST NOT write non-JSON banner text to stdout.
func runHiddenWatch(ctx context.Context, args []string, cfg Config) int {
	mgr, instanceID, preferredPort, err := newHiddenManager(args, cfg)
	if err != nil {
		return reportError(cfg, err)
	}
	if err := mgr.RunWatchdogLoop(ctx, instanceID, preferredPort); err != nil {
		return reportError(cfg, err)
	}
	return sandbox.ExitOK
}
