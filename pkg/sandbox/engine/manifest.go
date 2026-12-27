package engine

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

//go:embed manifest.json
var embeddedManifestJSON []byte

var (
	embeddedManifestOnce sync.Once
	embeddedManifestData *Manifest
	embeddedManifestErr  error
)

// Manifest maps logical engine series to verified per-platform archive metadata
// or system-only installation requirements.
type Manifest struct {
	SchemaVersion int                     `json:"schema_version"`
	UpdatedAt     string                  `json:"updated_at"`
	Engines       map[string]EngineSeries `json:"engines"`
}

// EngineSeries holds metadata and per-platform entries for one LTS series.
type EngineSeries struct {
	Family         string                   `json:"family"`
	Series         string                   `json:"series"`
	DefaultVersion string                   `json:"default_version"`
	Platforms      map[string]ManifestEntry `json:"platforms"`
}

// ManifestEntry describes an engine archive (or system-only discovery entry)
// for a single OS/architecture pair.
type ManifestEntry struct {
	Family      string `json:"family,omitempty"`
	Series      string `json:"series,omitempty"`
	Version     string `json:"version"`
	OS          string `json:"os,omitempty"`
	Arch        string `json:"arch,omitempty"`
	URL         string `json:"url,omitempty"`
	Format      string `json:"format,omitempty"` // "zip" | "tar.gz" | "tar.xz"
	SHA256      string `json:"sha256,omitempty"`
	SizeBytes   int64  `json:"size_bytes,omitempty"`
	SystemOnly  bool   `json:"system_only,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	// Placeholder marks entries whose sha256 has not yet been pinned to a
	// published checksum via signed manifest refresh.
	Placeholder bool `json:"placeholder,omitempty"`
}

// Clone returns a deep copy of m so callers can inspect or modify it without
// mutating shared state.
func (m *Manifest) Clone() *Manifest {
	if m == nil {
		return nil
	}
	cp := &Manifest{
		SchemaVersion: m.SchemaVersion,
		UpdatedAt:     m.UpdatedAt,
		Engines:       make(map[string]EngineSeries, len(m.Engines)),
	}
	for k, series := range m.Engines {
		seriesCopy := EngineSeries{
			Family:         series.Family,
			Series:         series.Series,
			DefaultVersion: series.DefaultVersion,
			Platforms:      make(map[string]ManifestEntry, len(series.Platforms)),
		}
		for pk, entry := range series.Platforms {
			seriesCopy.Platforms[pk] = entry
		}
		cp.Engines[k] = seriesCopy
	}
	return cp
}

// EmbeddedManifest parses and returns a deep copy of the embedded manifest.json.
func EmbeddedManifest() (*Manifest, error) {
	embeddedManifestOnce.Do(func() {
		var m Manifest
		if err := json.Unmarshal(embeddedManifestJSON, &m); err != nil {
			embeddedManifestErr = fmt.Errorf("parse embedded engine manifest: %w", err)
			return
		}
		embeddedManifestData = &m
	})
	if embeddedManifestErr != nil {
		return nil, embeddedManifestErr
	}
	return embeddedManifestData.Clone(), nil
}

// ResolveManifestEntry looks up the embedded manifest entry for spec and the
// requested goos/goarch pair.
func ResolveManifestEntry(spec sandbox.EngineSpec, goos, goarch string) (ManifestEntry, error) {
	m, err := EmbeddedManifest()
	if err != nil {
		return ManifestEntry{}, sandbox.NewExitError(sandbox.ExitRuntime, "load embedded manifest", err)
	}
	return m.Resolve(spec, goos, goarch)
}

// Resolve looks up spec for goos/goarch inside m.
func (m *Manifest) Resolve(spec sandbox.EngineSpec, goos, goarch string) (ManifestEntry, error) {
	if m == nil {
		return ManifestEntry{}, sandbox.NewExitError(sandbox.ExitRuntime, "engine manifest is nil", nil)
	}
	validated, err := sandbox.ValidateEngineSpec(spec.String())
	if err != nil {
		return ManifestEntry{}, err
	}

	seriesKey := validated.Family + "@" + seriesOfVersion(validated.Version)
	series, ok := m.Engines[seriesKey]
	if !ok {
		return ManifestEntry{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("engine series %q not found in manifest", seriesKey),
			"use mysql@8.4, mysql@8.0, mariadb@11.8, or mariadb@10.11",
			nil,
		)
	}

	platKey := strings.ToLower(strings.TrimSpace(goos)) + "/" + strings.ToLower(strings.TrimSpace(goarch))
	entry, ok := series.Platforms[platKey]
	if !ok {
		return ManifestEntry{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("no manifest entry for %s on platform %s", seriesKey, platKey),
			"supply a compatible local installation via --engine-dir <path>",
			nil,
		)
	}

	if entry.Version == "" {
		entry.Version = series.DefaultVersion
	}

	// If the caller pinned an exact 3-part patch version, require exact match.
	vParts := strings.Split(validated.Version, ".")
	if len(vParts) == 3 && entry.Version != validated.Version {
		return ManifestEntry{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("manifest pins %s at %s, not requested patch %s", seriesKey, entry.Version, validated.Version),
			fmt.Sprintf("request %s (or %s@%s), or provide %s via --engine-dir <path>", seriesKey, validated.Family, entry.Version, validated.String()),
			nil,
		)
	}

	entry.Family = firstNonEmpty(entry.Family, series.Family, validated.Family)
	entry.Series = firstNonEmpty(entry.Series, series.Series, seriesOfVersion(validated.Version))
	entry.OS = strings.ToLower(strings.TrimSpace(goos))
	entry.Arch = strings.ToLower(strings.TrimSpace(goarch))
	return entry, nil
}

// ResolveMirrorURL resolves an explicit mirror URL override, falling back to
// DBBOX_MIRROR_URL and PRODMASK_SANDBOX_MIRROR_URL.
func ResolveMirrorURL(explicit string) string {
	return strings.TrimSpace(firstNonEmpty(
		explicit,
		os.Getenv("DBBOX_MIRROR_URL"),
		os.Getenv("PRODMASK_SANDBOX_MIRROR_URL"),
	))
}

// ApplyMirrorURL rewrites entryURL to fetch the archive filename from mirrorURL
// while preserving strict SHA-256 verification on the downloaded payload.
func ApplyMirrorURL(entryURL, mirrorURL string) (string, error) {
	mirror := strings.TrimSpace(mirrorURL)
	if mirror == "" {
		return entryURL, nil
	}
	parsedMirror, err := url.Parse(mirror)
	if err != nil || (parsedMirror.Scheme != "http" && parsedMirror.Scheme != "https") || parsedMirror.Host == "" {
		return "", sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("invalid mirror URL %q", mirror),
			"set DBBOX_MIRROR_URL / PRODMASK_SANDBOX_MIRROR_URL to a valid http:// or https:// base URL",
			err,
		)
	}
	parsedOrig, err := url.Parse(entryURL)
	if err != nil || parsedOrig.Path == "" {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("invalid manifest archive URL %q", entryURL), err)
	}
	filename := path.Base(parsedOrig.Path)
	if filename == "" || filename == "." || filename == "/" {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("cannot derive archive filename from %q", entryURL), nil)
	}
	base := strings.TrimRight(mirror, "/")
	return base + "/" + filename, nil
}

// VerifySignature verifies an Ed25519 signature over a raw manifest payload for
// signed manifest updates. Fails closed with ExitIntegrity (5) on invalid key,
// malformed signature, or verification mismatch.
func VerifySignature(manifestPayload, signature []byte, pubKey ed25519.PublicKey) error {
	if len(pubKey) != ed25519.PublicKeySize {
		return sandbox.NewExitError(
			sandbox.ExitIntegrity,
			fmt.Sprintf("invalid Ed25519 public key length %d (expected %d)", len(pubKey), ed25519.PublicKeySize),
			nil,
		)
	}
	if len(signature) != ed25519.SignatureSize {
		return sandbox.NewExitError(
			sandbox.ExitIntegrity,
			fmt.Sprintf("invalid Ed25519 signature length %d (expected %d)", len(signature), ed25519.SignatureSize),
			nil,
		)
	}
	if len(manifestPayload) == 0 {
		return sandbox.NewExitError(sandbox.ExitIntegrity, "refusing to verify signature over empty manifest payload", nil)
	}
	if !ed25519.Verify(pubKey, manifestPayload, signature) {
		return sandbox.NewExitError(sandbox.ExitIntegrity, "manifest Ed25519 signature verification failed", nil)
	}
	return nil
}

func isValidPinnedSHA256(sum string, placeholder bool) bool {
	if placeholder {
		return false
	}
	s := strings.ToLower(strings.TrimSpace(sum))
	if len(s) != 64 {
		return false
	}
	if _, err := hex.DecodeString(s); err != nil {
		return false
	}
	// Reject all-zero placeholder digests even if placeholder flag was omitted.
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return true
		}
	}
	return false
}
