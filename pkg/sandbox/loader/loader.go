package loader

import (
	"context"
	"strings"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

const maxSanitizedErrorLen = 256

// Loader coordinates optional pre-load dump verification (LoadGate) and
// hardened streaming SQL import via the bundled mysql/mariadb client.
type Loader struct {
	// Gate is an optional pre-load verification hook. Standalone dbbox leaves
	// Gate nil; embedders supply a fail-closed evidence/PII gate.
	Gate sandbox.LoadGate
}

// New creates a Loader with the optional LoadGate hook.
func New(gate sandbox.LoadGate) *Loader {
	return &Loader{Gate: gate}
}

// Inspect validates dump input constraints before any instance state is created
// on disk, delegating to Gate when configured.
func (l *Loader) Inspect(ctx context.Context, dumpPath string, opts sandbox.GateOptions) (sandbox.GateResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return sandbox.GateResult{}, err
	}

	if strings.TrimSpace(dumpPath) == "" {
		return sandbox.GateResult{}, sandbox.NewExitError(sandbox.ExitUsage, "dump path is required", nil)
	}

	// Stdin streaming ("-") must never spool to disk and strictly requires --no-scan.
	if dumpPath == "-" {
		if !opts.NoScan {
			return sandbox.GateResult{}, sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				"reading dump from stdin ('-') requires --no-scan",
				"pass --no-scan to stream from stdin without pre-flight scanning, or write the dump to a file",
				nil,
			)
		}
		return sandbox.GateResult{
			Provenance: sandbox.ProvenanceUnverifiedLocal,
			Summary:    "stdin dump (--no-scan)",
		}, nil
	}

	// Reject unsupported .zst / .zstd archives in v0.1 before touching state.
	lower := strings.ToLower(dumpPath)
	if strings.HasSuffix(lower, ".zst") || strings.HasSuffix(lower, ".zstd") {
		return sandbox.GateResult{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"zstd (.zst) dumps are not supported in v0.1",
			"decompress the dump to .sql or .sql.gz before loading",
			nil,
		)
	}

	// When a LoadGate is registered and either scanning is enabled OR an explicit
	// EvidencePath was provided (even alongside --no-scan), let Gate validate or
	// reject the combination rather than silently bypassing Gate.
	if l != nil && l.Gate != nil && (!opts.NoScan || strings.TrimSpace(opts.EvidencePath) != "") {
		return l.Gate(ctx, dumpPath, opts)
	}

	if opts.NoScan {
		return sandbox.GateResult{
			Provenance: sandbox.ProvenanceUnverifiedLocal,
			Summary:    "pre-flight scan skipped (--no-scan)",
		}, nil
	}

	return sandbox.GateResult{
		Provenance: sandbox.ProvenanceUnverifiedLocal,
		Summary:    "unverified local dump",
	}, nil
}

// Load executes a hardened streaming dump load through SanitizeStream into the
// bundled client process.
func (l *Loader) Load(ctx context.Context, req ClientLoadRequest) (ClientLoadResult, error) {
	return ExecuteClientLoad(ctx, req)
}

// SanitizeErrorMessage extracts a concise MySQL/MariaDB client error summary
// while stripping single- and double-quoted raw values (such as row PII in
// Duplicate entry or syntax error snippets) before echoing to terminal or JSON.
func SanitizeErrorMessage(stderr string) string {
	line := selectPrimaryErrorLine(stderr)
	if line == "" {
		return "database client exited with an error"
	}

	// Handle MySQL syntax error snippets `near '...' at line N` first because
	// the raw SQL fragment inside `near '...'` can contain unescaped single quotes
	// or continue across multiple lines.
	line = redactNearSnippet(line)
	line = redactQuotedSpans(line, '\'', "'<redacted>'")
	line = redactQuotedSpans(line, '"', `"<redacted>"`)
	line = strings.TrimSpace(line)

	if len(line) > maxSanitizedErrorLen {
		line = strings.TrimSpace(line[:maxSanitizedErrorLen-3]) + "..."
	}
	if line == "" {
		return "database client exited with an error"
	}
	return line
}

func selectPrimaryErrorLine(stderr string) string {
	var fallback string
	for _, raw := range strings.Split(stderr, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		upper := strings.ToUpper(line)
		if strings.HasPrefix(upper, "ERROR ") || strings.HasPrefix(upper, "ERROR:") {
			return line
		}
		if fallback == "" && !strings.Contains(line, "[Warning]") {
			fallback = line
		}
	}
	if fallback != "" {
		return fallback
	}
	for _, raw := range strings.Split(stderr, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line != "" {
			return line
		}
	}
	return ""
}

// redactNearSnippet redacts the raw SQL excerpt in `near '...' at line N`.
// When `' at line ` is absent (e.g. a multi-line syntax error whose closing
// quote is on a later line), redacts unconditionally to end of line so unquoted
// numeric/card values after an inner quote never leak.
func redactNearSnippet(s string) string {
	lower := strings.ToLower(s)
	idx := strings.Index(lower, "near '")
	if idx < 0 {
		return s
	}
	afterOpen := idx + len("near '")
	restLower := lower[afterOpen:]
	if endRel := strings.LastIndex(restLower, "' at line "); endRel >= 0 {
		return s[:idx] + "near '<redacted>'" + s[afterOpen+endRel+1:]
	}
	return s[:idx] + "near '<redacted>'"
}

func redactQuotedSpans(s string, quote byte, replacement string) string {
	if strings.IndexByte(s, quote) < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		if s[i] != quote {
			b.WriteByte(s[i])
			i++
			continue
		}
		i++
		for i < len(s) {
			if s[i] == '\\' && i+1 < len(s) {
				i += 2
				continue
			}
			if s[i] == quote {
				if i+1 < len(s) && s[i+1] == quote {
					i += 2
					continue
				}
				i++
				break
			}
			i++
		}
		b.WriteString(replacement)
	}
	return b.String()
}
