// Package sandbox provides Docker-less, pure-Go lifecycle, snapshot,
// and safe dump-loading primitives for local MySQL and MariaDB sandboxes.
//
// The dbbox command and the public package github.com/ProdMask/dbbox share it.
package sandbox

import (
	"context"
	"io"
	"strings"
)

// Version identifies the current dbbox module version. Release builds may
// override it via -ldflags "-X github.com/ProdMask/dbbox/internal/sandbox.Version=vX.Y.Z".
var Version = "0.0.0-dev"

// OutputVersion is the "schema_version" of all JSON that the commands print. It
// is only raised when a field is renamed or removed, or means something else.
const OutputVersion = 1

// OfflineByEnv reports whether DBBOX_OFFLINE forbids network access: any value
// does, except empty, 0, false, no and off.
func OfflineByEnv(getenv func(string) string) bool {
	switch strings.ToLower(strings.TrimSpace(getenv("DBBOX_OFFLINE"))) {
	case "", "0", "false", "no", "off":
		return false
	}
	return true
}

// GateOptions are the wishes of the user. The gate decides what they are worth.
type GateOptions struct {
	EvidencePath  string
	AllowUnmasked bool
	NoScan        bool
}

// GateResult reports the outcome of a LoadGate check.
type GateResult struct {
	// Provenance is what the program wants to tell about the dump, at most
	// MaxProvenanceLen bytes without control characters. "ls" and "inspect" show
	// it until somebody can write to the sandbox; then it becomes "modified".
	Provenance Provenance
}

// LoadGate checks a dump before a sandbox is created from it, and an error keeps
// it from being loaded. It is asked for every dump that "up" and "run" get with
// --from, also with NoScan. For a dump from standard input or a pipe dumpPath is "-"; the gate
// can't read it and only decides whether that is allowed. Nothing else asks it:
// "sql", "exec" and a connection string can write anything, after which the
// Provenance is "modified". The dbbox program has no gate.
type LoadGate func(ctx context.Context, dumpPath string, opts GateOptions) (GateResult, error)

// Options configures a sandbox Manager instance.
type Options struct {
	// CacheDir overrides the shared verified-binary and golden-template cache.
	CacheDir string
	// StateDir overrides per-caller instance state storage.
	StateDir string
	// RuntimeDir overrides ephemeral socket/IPC directory storage.
	RuntimeDir string
	// MirrorURL is the server for engine downloads; empty means DBBOX_MIRROR_URL.
	MirrorURL string
	// Offline forbids downloads, as DBBOX_OFFLINE does.
	Offline bool
	// SelfCmd specifies the hidden argv prefix used when self-execing the
	// supervisor or watchdog, by default ["__supervise"]. A program that offers the
	// commands below one of its own, as "myapp db up", needs ["db", "__supervise"].
	// Programs that call RunIfSupervisor don't need it.
	SelfCmd []string
	// LoadGate optionally checks the dump of --from before a sandbox is created.
	LoadGate LoadGate
	// Progress receives one line for every slow step (engine download, unpacking)
	// and for notices about the engine, a line every few seconds while a command
	// waits for a server or for another command, and the end of the server log when
	// a start or a dump load fails. On a terminal it also gets percentages. Writes
	// can come from several goroutines. nil means silent. The dbbox CLI sets it to
	// stderr.
	Progress io.Writer
}
