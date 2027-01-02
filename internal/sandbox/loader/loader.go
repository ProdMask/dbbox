package loader

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

const maxSanitizedErrorLen = 256

var clientErrorLine = regexp.MustCompile(`^ERROR ([0-9]+) \([0-9A-Z]+\)[^:]*: `)

// nameOnlyErrors are the server errors whose quoted words are names of tables,
// columns, collations and so on. Every other error may quote values of rows.
var nameOnlyErrors = map[string]struct{}{
	"1005": {}, "1007": {}, "1008": {}, "1044": {}, "1045": {}, "1048": {}, "1049": {}, "1050": {},
	"1051": {}, "1052": {}, "1054": {}, "1055": {}, "1059": {}, "1060": {}, "1061": {}, "1067": {},
	"1071": {}, "1072": {}, "1074": {}, "1090": {}, "1091": {}, "1093": {}, "1100": {}, "1101": {},
	"1102": {}, "1103": {}, "1109": {}, "1110": {}, "1114": {}, "1115": {}, "1118": {}, "1128": {},
	"1136": {}, "1137": {}, "1142": {}, "1143": {}, "1146": {}, "1153": {}, "1163": {}, "1166": {},
	"1170": {}, "1176": {}, "1193": {}, "1214": {}, "1215": {}, "1227": {}, "1228": {}, "1229": {},
	"1231": {}, "1235": {}, "1238": {}, "1253": {}, "1264": {}, "1265": {}, "1267": {}, "1273": {},
	"1286": {}, "1289": {}, "1290": {}, "1294": {}, "1304": {}, "1305": {}, "1347": {}, "1356": {},
	"1359": {}, "1360": {}, "1364": {}, "1370": {}, "1406": {}, "1418": {}, "1419": {}, "1442": {},
	"1449": {}, "1451": {}, "1452": {}, "1524": {}, "1537": {}, "1553": {}, "1630": {}, "1701": {},
	"1813": {}, "1822": {}, "1824": {}, "1826": {}, "1832": {}, "3105": {}, "3730": {}, "3734": {},
	"3780": {}, "3819": {}, "4025": {}, "4161": {},
}

// Loader coordinates optional pre-load dump verification (LoadGate) and
// hardened streaming SQL import via the bundled mysql/mariadb client.
type Loader struct {
	// Gate is asked for the dump of --from before a sandbox is created. Standalone
	// dbbox leaves it nil; embedders supply a fail-closed evidence/PII gate.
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

	// Reject unsupported .zst / .zstd archives before touching state.
	lower := strings.ToLower(dumpPath)
	if strings.HasSuffix(lower, ".zst") || strings.HasSuffix(lower, ".zstd") {
		return sandbox.GateResult{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"zstd (.zst) dumps are not supported",
			"decompress the dump to .sql or .sql.gz before loading",
			nil,
		)
	}

	// Tell about a wrong file format before a sandbox is created. That the file
	// can be read is the caller's check. A pipe would lose what is read here, or by
	// the gate, so it is treated like standard input.
	if fi, err := os.Stat(dumpPath); err == nil && !fi.Mode().IsRegular() {
		dumpPath = "-"
	} else if err == nil {
		f, err := OpenDump(dumpPath)
		if err != nil {
			return sandbox.GateResult{}, err
		}
		_ = f.Close()
	}

	if l != nil && l.Gate != nil {
		res, err := l.Gate(ctx, dumpPath, opts)
		if err == nil && !usableProvenance(string(res.Provenance)) {
			return res, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf(
				"the check of the dump returned an unusable provenance text: at most %d bytes, no control characters", sandbox.MaxProvenanceLen), nil)
		}
		var ee *sandbox.ExitError
		if err != nil && !errors.As(err, &ee) {
			err = sandbox.NewExitError(sandbox.ExitRefusal, "the dump was refused", err).Because(sandbox.ReasonLoadFailed)
		}
		return res, err
	}

	return sandbox.GateResult{Provenance: sandbox.ProvenanceUnverifiedLocal}, nil
}

func usableProvenance(s string) bool {
	return len(s) <= sandbox.MaxProvenanceLen && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// Load executes a hardened streaming dump load through SanitizeStream into the
// bundled client process.
func (l *Loader) Load(ctx context.Context, req ClientLoadRequest) (ClientLoadResult, error) {
	return ExecuteClientLoad(ctx, req)
}

// SanitizeErrorMessage picks the error of the server out of the output of a
// mysql or mariadb client. Values of rows are replaced, names are kept.
func SanitizeErrorMessage(stderr string) string {
	line := cleanMessage(selectErrorLine(stderr))
	if m := clientErrorLine.FindStringSubmatchIndex(line); m != nil {
		code, text := line[m[2]:m[3]], line[m[1]:]
		_, namesOnly := nameOnlyErrors[code]
		switch {
		case namesOnly || (len(code) == 4 && code[0] == '2'): // 2xxx come from the client itself
		case code == "1644":
			line = line[:m[1]] + "<text of a SIGNAL statement redacted>"
		default:
			line = line[:m[1]] + redactValue(text)
		}
	} else {
		line = redactValue(line)
	}
	if len(line) > maxSanitizedErrorLen {
		line = strings.TrimSpace(line[:maxSanitizedErrorLen-3]) + "..."
	}
	if line == "" {
		return "database client exited with an error"
	}
	return line
}

// selectErrorLine returns the last line with an error number. The mariadb client
// prints the failed statement first, and that can contain any text.
func selectErrorLine(stderr string) string {
	var numbered, first string
	for _, raw := range strings.Split(stderr, "\n") {
		line := strings.TrimSpace(raw)
		if clientErrorLine.MatchString(line) {
			numbered = line
		} else if first == "" || strings.Contains(first, "[Warning]") {
			if line != "" {
				first = line
			}
		}
	}
	if numbered != "" {
		return numbered
	}
	return first
}

// redactValue cuts from the first quote to the text that the server puts behind
// the value. It doesn't escape quotes inside the value, so the first quote after
// it says nothing.
func redactValue(msg string) string {
	start := strings.IndexAny(msg, `'"`)
	if start < 0 {
		return msg
	}
	for _, behind := range []string{"' for key ", "' for column ", "' for function ", "' at line ", "' at row "} {
		if end := strings.LastIndex(msg, behind); end >= start {
			return msg[:start] + "'<redacted>" + msg[end:]
		}
	}
	return msg[:start] + "'<redacted>'"
}

// cleanMessage replaces control characters, which could steer the terminal.
func cleanMessage(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

// databaseNameHint explains errors of dumps that put the name of their database
// in front of table names.
func databaseNameHint(msg, sourceDB, targetDB string) string {
	if sourceDB == "" || strings.EqualFold(sourceDB, targetDB) {
		return ""
	}
	m := clientErrorLine.FindStringSubmatch(msg)
	if m == nil {
		return ""
	}
	switch m[1] {
	case "1044", "1049", "1142", "1370":
	case "1146":
		if !strings.Contains(msg, "'"+sourceDB+".") {
			return ""
		}
	default:
		return ""
	}
	if sandbox.ValidateDBName(sourceDB) != nil {
		return fmt.Sprintf("the dump uses the database name %s in front of table names, and --db does not accept that name", cleanMessage(sourceDB))
	}
	return fmt.Sprintf("the dump uses the database name %s; try --db %s", sourceDB, sourceDB)
}
