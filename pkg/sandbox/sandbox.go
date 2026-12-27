// Package sandbox provides Docker-less, pure-Go lifecycle, snapshot,
// and safe dump-loading primitives for local MySQL and MariaDB sandboxes.
//
// It is designed to have zero dependency on ProdMask so both the standalone
// dbbox CLI and ProdMask (via pluggable LoadGate and SelfCmd hooks) share one
// engine implementation.
package sandbox

import "context"

// Version identifies the current dbbox module version. Release builds may
// override it via -ldflags "-X github.com/ProdMask/dbbox/pkg/sandbox.Version=vX.Y.Z".
var Version = "0.0.0-dev"

// GateOptions controls pre-load dump verification passed into LoadGate.
type GateOptions struct {
	EvidencePath  string
	AllowUnmasked bool
	NoScan        bool
}

// GateResult reports the outcome of a LoadGate check.
type GateResult struct {
	Provenance Provenance
	Summary    string
}

// LoadGate is an optional pre-load hook invoked before an instance is created
// or booted from a dump. Standalone dbbox leaves it nil; embedders such as
// ProdMask supply a fail-closed privacy/evidence gate.
type LoadGate func(ctx context.Context, dumpPath string, opts GateOptions) (GateResult, error)

// Options configures a sandbox Manager instance.
type Options struct {
	// CacheDir overrides the shared verified-binary and golden-template cache.
	CacheDir string
	// StateDir overrides per-caller instance state storage.
	StateDir string
	// RuntimeDir overrides ephemeral socket/IPC directory storage.
	RuntimeDir string
	// SelfCmd specifies the hidden argv prefix used when self-execing the
	// supervisor or watchdog (e.g. ["__supervise"] in dbbox, or
	// ["sandbox", "__supervise"] when embedded in prodmask).
	SelfCmd []string
	// LoadGate optionally validates dumps prior to creation/import.
	LoadGate LoadGate
}
