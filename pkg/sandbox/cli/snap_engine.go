package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/engine"
	"github.com/ProdMask/dbbox/pkg/sandbox/snapshot"
)

// --- snap ---

func printSnapUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s snap <subcommand> [args...] [flags]

Manage quiesced copy-on-write snapshots for a sandbox.

Subcommands:
  save <name> <snap-name>    [--note "..."] [--fast-quiesce] [--verify-full] [--force] [--json]
  restore <name> <snap-name> [--verify-full] [--json]
  ls <name>                  [--json]
  rm <name> <snap-name>      [--json]
`, cfg.cmdName())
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
		note        string
		fastQuiesce bool
		verifyFull  bool
		force       bool
		jsonOut     bool
	)
	fs.StringVar(&note, "note", "", "optional snapshot annotation")
	fs.BoolVar(&fastQuiesce, "fast-quiesce", false, "skip slow InnoDB flush during quiesce")
	fs.BoolVar(&verifyFull, "verify-full", false, "compute SHA-256 checksums for every file in snapshot")
	fs.BoolVar(&force, "force", false, "overwrite existing snapshot atomically")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(cfg.Stdout, "Usage: %s snap save <name> <snap-name> [--note \"...\"] [--fast-quiesce] [--verify-full] [--force] [--json]\n", cfg.cmdName())
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) != 2 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"snap save requires <name> and <snap-name>",
			fmt.Sprintf("usage: %s snap save <name> <snap-name> [--note \"...\"] [--fast-quiesce] [--verify-full] [--force] [--json]", cfg.cmdName()),
			nil,
		))
	}

	instName, snapName := parsed.positionals[0], parsed.positionals[1]
	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	res, err := mgr.SnapSave(ctx, instName, snapshot.SaveOptions{
		Name:        snapName,
		Note:        note,
		FastQuiesce: fastQuiesce,
		VerifyFull:  verifyFull,
		Force:       force,
	})
	if err != nil {
		return reportError(cfg, err)
	}

	if jsonOut {
		payload := struct {
			SchemaVersion int                  `json:"schema_version"`
			Instance      string               `json:"instance"`
			Snapshot      sandbox.SnapshotMeta `json:"snapshot"`
			CloneStats    snapshot.CloneStats  `json:"clone_stats"`
			WasRunning    bool                 `json:"was_running"`
			Restarted     bool                 `json:"restarted"`
		}{
			SchemaVersion: sandbox.StateSchemaVersion,
			Instance:      instName,
			Snapshot:      res.Meta,
			CloneStats:    res.CloneStats,
			WasRunning:    res.WasRunning,
			Restarted:     res.Restarted,
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	fmt.Fprintf(cfg.Stdout, "Saved snapshot %q for sandbox %s (%d files, %d bytes, backend=%s)\n",
		res.Meta.Name, instName, res.Meta.FileCount, res.Meta.TotalBytes, res.Meta.CoWBackend)
	return sandbox.ExitOK
}

func runSnapRestore(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("snap restore")
	var (
		verifyFull bool
		jsonOut    bool
	)
	fs.BoolVar(&verifyFull, "verify-full", false, "verify full SHA-256 checksums for every file")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(cfg.Stdout, "Usage: %s snap restore <name> <snap-name> [--verify-full] [--json]\n", cfg.cmdName())
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) != 2 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"snap restore requires <name> and <snap-name>",
			fmt.Sprintf("usage: %s snap restore <name> <snap-name> [--verify-full] [--json]", cfg.cmdName()),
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
		VerifyFull: verifyFull,
	})
	if err != nil {
		return reportError(cfg, err)
	}

	if jsonOut {
		payload := struct {
			SchemaVersion int                  `json:"schema_version"`
			Instance      string               `json:"instance"`
			Snapshot      sandbox.SnapshotMeta `json:"snapshot"`
			CloneStats    snapshot.CloneStats  `json:"clone_stats"`
			WasRunning    bool                 `json:"was_running"`
			Restarted     bool                 `json:"restarted"`
		}{
			SchemaVersion: sandbox.StateSchemaVersion,
			Instance:      instName,
			Snapshot:      res.Meta,
			CloneStats:    res.CloneStats,
			WasRunning:    res.WasRunning,
			Restarted:     res.Restarted,
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	fmt.Fprintf(cfg.Stdout, "Restored snapshot %q into sandbox %s (%d files, %d bytes, backend=%s)\n",
		res.Meta.Name, instName, res.Meta.FileCount, res.Meta.TotalBytes, res.CloneStats.Backend)
	return sandbox.ExitOK
}

func runSnapList(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("snap ls")
	var jsonOut bool
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(cfg.Stdout, "Usage: %s snap ls <name> [--json]\n", cfg.cmdName())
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
	if snaps == nil {
		snaps = []sandbox.SnapshotMeta{}
	}

	if jsonOut {
		payload := struct {
			SchemaVersion int                    `json:"schema_version"`
			Instance      string                 `json:"instance"`
			Snapshots     []sandbox.SnapshotMeta `json:"snapshots"`
		}{
			SchemaVersion: sandbox.StateSchemaVersion,
			Instance:      instName,
			Snapshots:     snaps,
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
	fmt.Fprintln(tw, "NAME\tENGINE\tFILES\tBYTES\tBACKEND\tCREATED\tNOTE")
	for _, s := range snaps {
		fmt.Fprintf(tw, "%s\t%s@%s\t%d\t%d\t%s\t%s\t%s\n",
			s.Name, s.Engine, s.Version, s.FileCount, s.TotalBytes, s.CoWBackend, s.CreatedAt.UTC().Format(time.RFC3339), s.Note)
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
		fmt.Fprintf(cfg.Stdout, "Usage: %s snap rm <name> <snap-name> [--json]\n", cfg.cmdName())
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
			SchemaVersion int    `json:"schema_version"`
			Instance      string `json:"instance"`
			Removed       string `json:"removed"`
		}{
			SchemaVersion: sandbox.StateSchemaVersion,
			Instance:      instName,
			Removed:       snapName,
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
	fmt.Fprintf(w, `Usage: %s engine <subcommand> [args...] [flags]

Manage verified local MySQL and MariaDB engine installations.

Subcommands:
  install <spec>        [--json]
  ls                    [--available] [--json]
  verify [<spec>]       [--json]
  rm <spec>             [--prune-templates] [--json]
`, cfg.cmdName())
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
		return runEngineRemove(rest, cfg)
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
		fmt.Fprintf(cfg.Stdout, "Usage: %s engine install <spec> [--json]\n", cfg.cmdName())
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

	if jsonOut {
		payload := struct {
			SchemaVersion int `json:"schema_version"`
			Engine        struct {
				Family    string `json:"family"`
				Version   string `json:"version"`
				BaseDir   string `json:"basedir"`
				ServerBin string `json:"server_bin"`
				ClientBin string `json:"client_bin,omitempty"`
				Source    string `json:"source"`
				CacheKey  string `json:"cache_key,omitempty"`
			} `json:"engine"`
		}{
			SchemaVersion: sandbox.StateSchemaVersion,
		}
		payload.Engine.Family = resolved.Spec.Family
		payload.Engine.Version = resolved.Spec.Version
		payload.Engine.BaseDir = resolved.BaseDir
		payload.Engine.ServerBin = resolved.ServerBin
		payload.Engine.ClientBin = resolved.ClientBin
		payload.Engine.Source = resolved.Source
		payload.Engine.CacheKey = resolved.CacheKey
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	fmt.Fprintf(cfg.Stdout, "Installed %s@%s (%s) at %s\n", resolved.Spec.Family, resolved.Spec.Version, resolved.Source, resolved.BaseDir)
	return sandbox.ExitOK
}

type availablePlatformJSON struct {
	Platform    string `json:"platform"`
	Version     string `json:"version"`
	Format      string `json:"format,omitempty"`
	SizeBytes   int64  `json:"size_bytes,omitempty"`
	SystemOnly  bool   `json:"system_only,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

type availableSeriesJSON struct {
	Spec           string                  `json:"spec"`
	Family         string                  `json:"family"`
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
		fmt.Fprintf(cfg.Stdout, "Usage: %s engine ls [--available] [--json]\n", cfg.cmdName())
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
					Platform:    pk,
					Version:     ver,
					Format:      e.Format,
					SizeBytes:   e.SizeBytes,
					SystemOnly:  e.SystemOnly,
					Remediation: e.Remediation,
				})
			}
			out = append(out, availableSeriesJSON{
				Spec:           k,
				Family:         s.Family,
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
				SchemaVersion: sandbox.StateSchemaVersion,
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
	if items == nil {
		items = []engine.InstalledEngine{}
	}

	if jsonOut {
		payload := struct {
			SchemaVersion int                      `json:"schema_version"`
			Installed     []engine.InstalledEngine `json:"installed"`
		}{
			SchemaVersion: sandbox.StateSchemaVersion,
			Installed:     items,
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
	fmt.Fprintln(tw, "KEY\tENGINE\tPLATFORM\tVERIFIED\tBASEDIR")
	for _, it := range items {
		fmt.Fprintf(tw, "%s\t%s@%s\t%s/%s\t%t\t%s\n", it.Key, it.Family, it.Version, it.OS, it.Arch, it.Verified, it.BaseDir)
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
		fmt.Fprintf(cfg.Stdout, "Usage: %s engine verify [<spec>] [--json]\n", cfg.cmdName())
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
		items, verifyErr = mgr.EngineVerify()
	}
	if verifyErr != nil {
		return reportError(cfg, verifyErr)
	}
	if items == nil {
		items = []engine.InstalledEngine{}
	}

	if jsonOut {
		payload := struct {
			SchemaVersion int                      `json:"schema_version"`
			Verified      []engine.InstalledEngine `json:"verified"`
		}{
			SchemaVersion: sandbox.StateSchemaVersion,
			Verified:      items,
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
	for _, it := range items {
		fmt.Fprintf(cfg.Stdout, "OK %s (%s@%s)\n", it.Key, it.Family, it.Version)
	}
	return sandbox.ExitOK
}

func runEngineRemove(args []string, cfg Config) int {
	fs := newFlagSet("engine rm")
	var (
		pruneTemplates bool
		jsonOut        bool
	)
	fs.BoolVar(&pruneTemplates, "prune-templates", false, "also remove cached golden templates for this engine")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(cfg.Stdout, "Usage: %s engine rm <spec> [--prune-templates] [--json]\n", cfg.cmdName())
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) != 1 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"engine rm requires exactly one engine spec",
			fmt.Sprintf("usage: %s engine rm <spec> [--prune-templates] [--json]", cfg.cmdName()),
			nil,
		))
	}

	specStr := parsed.positionals[0]
	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}
	if err := mgr.EngineRemove(specStr, pruneTemplates); err != nil {
		return reportError(cfg, err)
	}

	if jsonOut {
		payload := struct {
			SchemaVersion  int    `json:"schema_version"`
			Removed        string `json:"removed"`
			PruneTemplates bool   `json:"prune_templates"`
		}{
			SchemaVersion:  sandbox.StateSchemaVersion,
			Removed:        specStr,
			PruneTemplates: pruneTemplates,
		}
		if err := writeJSON(cfg.Stdout, payload); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	fmt.Fprintf(cfg.Stdout, "Removed cached engine %s\n", specStr)
	return sandbox.ExitOK
}

// --- Hidden internal supervision & watchdog commands ---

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

func parseHiddenLoopArgs(cmdName string, args []string) (instanceID string, preferredPort int, err error) {
	fs := newFlagSet(cmdName)
	fs.StringVar(&instanceID, "instance", "", "instance ID")
	fs.IntVar(&preferredPort, "preferred-port", 0, "preferred TCP port")

	parsed, parseErr := parseInterspersedFlags(fs, args)
	if parseErr != nil {
		return "", 0, sandbox.NewExitError(sandbox.ExitUsage, parseErr.Error(), nil)
	}
	if parsed.hasDashDash || len(parsed.positionals) > 0 {
		return "", 0, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("%s takes no positional arguments", cmdName), nil)
	}
	if instanceID == "" {
		return "", 0, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("%s requires --instance <id>", cmdName), nil)
	}
	if !isValidInstanceID(instanceID) {
		return "", 0, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid --instance %q: must match ^[a-z0-9]{8}$", instanceID), nil)
	}
	if preferredPort < 0 || preferredPort > 65535 {
		return "", 0, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid --preferred-port %d", preferredPort), nil)
	}
	return instanceID, preferredPort, nil
}

// runHiddenSupervise runs the detached per-instance supervisor loop. It MUST
// NOT emit any banner or non-JSON text to stdout because stdout is the
// readiness pipe consumed by the parent CLI.
func runHiddenSupervise(ctx context.Context, args []string, cfg Config) int {
	instanceID, preferredPort, err := parseHiddenLoopArgs("__supervise", args)
	if err != nil {
		return reportError(cfg, err)
	}
	mgr, err := newManager(cfg)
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
	instanceID, preferredPort, err := parseHiddenLoopArgs("__watch", args)
	if err != nil {
		return reportError(cfg, err)
	}
	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}
	if err := mgr.RunWatchdogLoop(ctx, instanceID, preferredPort); err != nil {
		return reportError(cfg, err)
	}
	return sandbox.ExitOK
}
