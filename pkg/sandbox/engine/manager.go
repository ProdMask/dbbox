package engine

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/flock"
)

const (
	verifiedSentinelName   = ".verified"
	maxSymlinkTargetBytes  = 4096
	maxSymlinkHops         = 40
	defaultDownloadTimeout = 30 * time.Minute
)

var (
	// Package-level limits (var so unit tests can exercise tight bounds cleanly).
	maxDownloadBytes       int64 = 2 << 30 // 2 GiB hard ceiling per archive download.
	maxArchiveExtractBytes int64 = 4 << 30 // 4 GiB ceiling across decompressed/extracted bytes.
	maxArchiveEntries            = 50_000  // Maximum entries allowed in any tar/zip archive.

	contentRange206Pattern = regexp.MustCompile(`^bytes\s+([0-9]+)-([0-9]+)/(\*|[0-9]+)$`)
	contentRange416Pattern = regexp.MustCompile(`^bytes\s+\*/([0-9]+)$`)
)

var preservedRootDirs = map[string]struct{}{
	"bin":     {},
	"lib":     {},
	"lib64":   {},
	"share":   {},
	"scripts": {},
}

var skippedRootDirs = map[string]struct{}{
	"mysql-test": {},
	"sql-bench":  {},
	"man":        {},
	"docs":       {},
	"doc":        {},
}

// Manager coordinates engine binary discovery, verified caching, resumable
// SHA-256 downloads, pure-Go extraction, and cache lifecycle operations.
type Manager struct {
	Layout     sandbox.Layout
	HTTPClient *http.Client
	Offline    bool
	MirrorURL  string
	GOOS       string
	GOARCH     string

	// Manifest optionally overrides the embedded manifest (primarily for tests
	// or custom refreshed manifests).
	Manifest *Manifest

	// detectSystemHook optionally overrides Driver.DetectSystemInstall in tests
	// so tests remain isolated from host database installations.
	detectSystemHook func(Driver, sandbox.EngineSpec) (string, bool)

	// symlinkHook optionally overrides os.Symlink during extraction (tests).
	symlinkHook func(oldname, newname string) error
}

// ResolvedEngine describes a verified engine installation ready for template
// initialization or server startup.
type ResolvedEngine struct {
	Spec      sandbox.EngineSpec
	BaseDir   string
	ServerBin string
	ClientBin string
	Source    string // "override" | "cache" | "system" | "downloaded"
	CacheKey  string
}

// InstalledEngine summarizes one cached engine directory under <cache>/engines.
type InstalledEngine struct {
	Key        string    `json:"key"`
	Family     string    `json:"family"`
	Version    string    `json:"version"`
	OS         string    `json:"os"`
	Arch       string    `json:"arch"`
	BaseDir    string    `json:"basedir"`
	SHA256     string    `json:"sha256,omitempty"`
	Verified   bool      `json:"verified"`
	VerifiedAt time.Time `json:"verified_at,omitempty"`
}

type verifiedMarker struct {
	SchemaVersion int       `json:"schema_version"`
	Key           string    `json:"key"`
	Family        string    `json:"family"`
	Version       string    `json:"version"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	SHA256        string    `json:"sha256"`
	VerifiedAt    time.Time `json:"verified_at"`
}

// EngineCacheKey returns the canonical directory key under <cache>/engines/.
func EngineCacheKey(family, version, goos, goarch string) string {
	return fmt.Sprintf("%s-%s-%s-%s",
		strings.ToLower(strings.TrimSpace(family)),
		strings.TrimSpace(version),
		strings.ToLower(strings.TrimSpace(goos)),
		strings.ToLower(strings.TrimSpace(goarch)),
	)
}

func (m *Manager) effectiveGOOS() string {
	if m != nil && strings.TrimSpace(m.GOOS) != "" {
		return strings.ToLower(strings.TrimSpace(m.GOOS))
	}
	return runtime.GOOS
}

func (m *Manager) effectiveGOARCH() string {
	if m != nil && strings.TrimSpace(m.GOARCH) != "" {
		return strings.ToLower(strings.TrimSpace(m.GOARCH))
	}
	return runtime.GOARCH
}

func (m *Manager) isOffline() bool {
	if m != nil && m.Offline {
		return true
	}
	return isTruthyEnv("DBBOX_OFFLINE") || isTruthyEnv("PRODMASK_SANDBOX_OFFLINE")
}

func (m *Manager) effectiveMirrorURL() string {
	if m != nil {
		return ResolveMirrorURL(m.MirrorURL)
	}
	return ResolveMirrorURL("")
}

func (m *Manager) httpClient() *http.Client {
	if m != nil && m.HTTPClient != nil {
		return m.HTTPClient
	}
	return &http.Client{Timeout: defaultDownloadTimeout}
}

func (m *Manager) resolveManifestEntry(spec sandbox.EngineSpec, goos, goarch string) (ManifestEntry, error) {
	if m != nil && m.Manifest != nil {
		return m.Manifest.Resolve(spec, goos, goarch)
	}
	return ResolveManifestEntry(spec, goos, goarch)
}

func (m *Manager) detectSystem(driver Driver, spec sandbox.EngineSpec) (string, bool) {
	if m != nil && m.detectSystemHook != nil {
		return m.detectSystemHook(driver, spec)
	}
	return driver.DetectSystemInstall(spec)
}

// Resolve locates or installs the requested engine binary following the strict
// resolution order:
//  1. --engine-dir / DBBOX_ENGINE_DIR / PRODMASK_SANDBOX_ENGINE_DIR override
//  2. Verified local cache (<cache>/engines/<key> with .verified sentinel)
//  3. System / Homebrew discovery (primary for macOS & Linux arm64 MariaDB)
//  4. Verified download from manifest (fail-closed ExitRuntime if Offline)
func (m *Manager) Resolve(ctx context.Context, spec sandbox.EngineSpec, engineDirOverride string) (ResolvedEngine, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	validated, err := sandbox.ValidateEngineSpec(spec.String())
	if err != nil {
		return ResolvedEngine{}, err
	}
	driver, err := DriverFor(validated.Family)
	if err != nil {
		return ResolvedEngine{}, err
	}

	goos := m.effectiveGOOS()
	goarch := m.effectiveGOARCH()

	// Step 1: Explicit --engine-dir or environment override (zero HTTP).
	override := strings.TrimSpace(firstNonEmpty(
		engineDirOverride,
		os.Getenv("DBBOX_ENGINE_DIR"),
		os.Getenv("PRODMASK_SANDBOX_ENGINE_DIR"),
	))
	if override != "" {
		return m.resolveFromOverride(ctx, validated, driver, override, goos)
	}

	// Step 2: Verified local cache (zero HTTP).
	if cached, ok := m.resolveFromCache(validated, driver, goos, goarch); ok {
		return cached, nil
	}

	// Step 3: System / Homebrew discovery (primary for macOS & Linux arm64 MariaDB).
	if sysDir, ok := m.detectSystem(driver, validated); ok {
		return m.resolveFromSystemDir(ctx, validated, driver, sysDir, goos)
	}

	// Step 4: Manifest lookup + verified network download (unless offline or system_only).
	entry, err := m.resolveManifestEntry(validated, goos, goarch)
	if err != nil {
		return ResolvedEngine{}, err
	}
	if entry.SystemOnly {
		return ResolvedEngine{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("%s has no official portable archive for %s/%s and no local installation was detected", validated.String(), goos, goarch),
			entry.Remediation,
			nil,
		)
	}
	if m.isOffline() {
		return ResolvedEngine{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("offline mode enabled: engine %s (%s/%s) is not in local cache", validated.String(), goos, goarch),
			fmt.Sprintf("pre-populate the cache with 'dbbox engine install %s' while online or pass --engine-dir <path>", validated.String()),
			nil,
		)
	}

	return m.downloadAndInstall(ctx, driver, entry)
}

func (m *Manager) resolveFromOverride(
	ctx context.Context,
	spec sandbox.EngineSpec,
	driver Driver,
	overrideDir string,
	goos string,
) (ResolvedEngine, error) {
	fi, err := os.Stat(overrideDir)
	if err != nil || !fi.IsDir() {
		return ResolvedEngine{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("--engine-dir %q is not an accessible directory", overrideDir),
			"provide a valid directory containing bin/mysqld or bin/mariadbd",
			err,
		)
	}

	// Search for either mysqld or mariadbd so a wrong-family directory is
	// explicitly detected via --version and rejected with ExitUsage (2).
	binPath, ok := locateAnyServerBinaryForOS(overrideDir, spec.Family, goos)
	if !ok {
		return ResolvedEngine{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("no mysqld or mariadbd server binary found under --engine-dir %q", overrideDir),
			"point --engine-dir at the engine basedir containing bin/mysqld or bin/mariadbd",
			nil,
		)
	}

	probe, err := probeBinaryVersion(ctx, binPath)
	if err != nil {
		return ResolvedEngine{}, err
	}
	if probe.Family != spec.Family {
		return ResolvedEngine{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("engine family mismatch: --engine-dir %q provides %s (%s), but requested %s", overrideDir, probe.Family, probe.Version, spec.String()),
			fmt.Sprintf("pass --engine %s@%s or point --engine-dir at a %s installation", probe.Family, seriesOfVersion(probe.Version), spec.Family),
			nil,
		)
	}

	clientBin, _ := driver.ClientBinary(overrideDir)
	return ResolvedEngine{
		Spec: sandbox.EngineSpec{
			Family:  probe.Family,
			Version: probe.Version,
		},
		BaseDir:   filepath.Clean(overrideDir),
		ServerBin: binPath,
		ClientBin: clientBin,
		Source:    "override",
	}, nil
}

func (m *Manager) resolveFromCache(
	spec sandbox.EngineSpec,
	driver Driver,
	goos, goarch string,
) (ResolvedEngine, bool) {
	installed, err := m.ListInstalled()
	if err != nil {
		return ResolvedEngine{}, false
	}

	// Collect verified matches for (family, version/series, goos, goarch).
	var matches []InstalledEngine
	for _, item := range installed {
		if !item.Verified {
			continue
		}
		if item.Family != spec.Family || item.OS != goos || item.Arch != goarch {
			continue
		}
		if !versionMatchesSpec(item.Version, spec.Version) {
			continue
		}
		if _, ok := locateServerBinaryForOS(item.BaseDir, spec.Family, goos); !ok {
			continue
		}
		matches = append(matches, item)
	}
	if len(matches) == 0 {
		return ResolvedEngine{}, false
	}

	// Prefer the manifest's pinned version if present; otherwise highest patch.
	if entry, err := m.resolveManifestEntry(spec, goos, goarch); err == nil && !entry.SystemOnly {
		for _, item := range matches {
			if item.Version == entry.Version {
				return m.buildResolvedFromInstalled(item, driver, goos, "cache"), true
			}
		}
	}
	sort.Slice(matches, func(i, j int) bool {
		return compareSemver(matches[i].Version, matches[j].Version) > 0
	})
	return m.buildResolvedFromInstalled(matches[0], driver, goos, "cache"), true
}

func (m *Manager) buildResolvedFromInstalled(item InstalledEngine, driver Driver, goos, source string) ResolvedEngine {
	serverBin, _ := locateServerBinaryForOS(item.BaseDir, item.Family, goos)
	clientBin, _ := locateClientBinaryForOS(item.BaseDir, item.Family, goos)
	return ResolvedEngine{
		Spec: sandbox.EngineSpec{
			Family:  item.Family,
			Version: item.Version,
		},
		BaseDir:   item.BaseDir,
		ServerBin: serverBin,
		ClientBin: clientBin,
		Source:    source,
		CacheKey:  item.Key,
	}
}

func (m *Manager) resolveFromSystemDir(
	ctx context.Context,
	spec sandbox.EngineSpec,
	driver Driver,
	sysDir string,
	goos string,
) (ResolvedEngine, error) {
	serverBin, ok := locateServerBinaryForOS(sysDir, spec.Family, goos)
	if !ok {
		return ResolvedEngine{}, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("system installation %q does not contain a %s server binary", sysDir, spec.Family),
			nil,
		)
	}
	version := spec.Version
	if probe, err := probeBinaryVersion(ctx, serverBin); err == nil && probe.Family == spec.Family {
		version = probe.Version
	}
	clientBin, _ := locateClientBinaryForOS(sysDir, spec.Family, goos)
	return ResolvedEngine{
		Spec: sandbox.EngineSpec{
			Family:  spec.Family,
			Version: version,
		},
		BaseDir:   filepath.Clean(sysDir),
		ServerBin: serverBin,
		ClientBin: clientBin,
		Source:    "system",
	}, nil
}

// Install downloads (resumably), verifies SHA-256, extracts with containment
// checks, and preflight-probes an engine archive into <cache>/engines/<key>.
func (m *Manager) Install(ctx context.Context, spec sandbox.EngineSpec) (ResolvedEngine, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	validated, err := sandbox.ValidateEngineSpec(spec.String())
	if err != nil {
		return ResolvedEngine{}, err
	}
	driver, err := DriverFor(validated.Family)
	if err != nil {
		return ResolvedEngine{}, err
	}
	goos := m.effectiveGOOS()
	goarch := m.effectiveGOARCH()

	entry, err := m.resolveManifestEntry(validated, goos, goarch)
	if err != nil {
		return ResolvedEngine{}, err
	}
	if entry.SystemOnly {
		return ResolvedEngine{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("%s has no official portable archive for %s/%s", validated.String(), goos, goarch),
			entry.Remediation,
			nil,
		)
	}
	if m.isOffline() {
		return ResolvedEngine{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("offline mode enabled: cannot download %s (%s/%s)", validated.String(), goos, goarch),
			"unset DBBOX_OFFLINE/PRODMASK_SANDBOX_OFFLINE or provide an installation via --engine-dir <path>",
			nil,
		)
	}
	return m.downloadAndInstall(ctx, driver, entry)
}

func (m *Manager) downloadAndInstall(ctx context.Context, driver Driver, entry ManifestEntry) (ResolvedEngine, error) {
	key := EngineCacheKey(entry.Family, entry.Version, entry.OS, entry.Arch)
	finalDir := filepath.Join(m.Layout.EnginesDir(), key)

	// Acquire Tier 3 cache lock (outside the extracted directory; never holds global.lock).
	lock, err := flock.Acquire(ctx, m.Layout.EngineLockPath(key))
	if err != nil {
		return ResolvedEngine{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("acquire engine cache lock for %s", key), err)
	}
	defer func() { _ = lock.Release() }()
	_ = lock.WriteHolderInfo(os.Getpid())

	// Double-check cache after acquiring lock in case a peer finished installing.
	if item, ok := readInstalledEngine(finalDir, key); ok && item.Verified {
		if _, hasBin := locateServerBinaryForOS(finalDir, entry.Family, entry.OS); hasBin {
			return m.buildResolvedFromInstalled(item, driver, entry.OS, "cache"), nil
		}
	}

	if !isValidPinnedSHA256(entry.SHA256, entry.Placeholder) {
		return ResolvedEngine{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("manifest checksum for %s@%s (%s/%s) is an unpinned placeholder", entry.Family, entry.Version, entry.OS, entry.Arch),
			"update the signed manifest or supply a local installation via --engine-dir <path>",
			nil,
		)
	}

	downloadURL, err := ApplyMirrorURL(entry.URL, m.effectiveMirrorURL())
	if err != nil {
		return ResolvedEngine{}, err
	}

	if err := os.MkdirAll(m.Layout.DownloadsDir(), 0o755); err != nil {
		return ResolvedEngine{}, sandbox.NewExitError(sandbox.ExitRuntime, "create downloads cache directory", err)
	}
	if err := os.MkdirAll(m.Layout.EnginesDir(), 0o755); err != nil {
		return ResolvedEngine{}, sandbox.NewExitError(sandbox.ExitRuntime, "create engines cache directory", err)
	}

	wantSHA := strings.ToLower(strings.TrimSpace(entry.SHA256))
	partPath := filepath.Join(m.Layout.DownloadsDir(), wantSHA+".part")

	if err := m.downloadResumable(ctx, downloadURL, partPath, entry.SizeBytes); err != nil {
		return ResolvedEngine{}, err
	}

	if err := verifyFileSHA256(partPath, wantSHA); err != nil {
		// Remove corrupt .part file so subsequent attempts start cleanly.
		_ = sandbox.RemoveWithRetry(partPath)
		return ResolvedEngine{}, err
	}

	tmpSuffix, err := randomHex(6)
	if err != nil {
		return ResolvedEngine{}, sandbox.NewExitError(sandbox.ExitRuntime, "generate extraction staging suffix", err)
	}
	tmpDir := filepath.Join(m.Layout.EnginesDir(), key+".tmp-"+tmpSuffix)
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return ResolvedEngine{}, sandbox.NewExitError(sandbox.ExitRuntime, "create engine extraction staging directory", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = sandbox.RemoveAllWithRetry(tmpDir)
		}
	}()

	if err := extractArchive(partPath, entry.Format, tmpDir, m.symlinkHook); err != nil {
		return ResolvedEngine{}, err
	}

	serverBin, ok := locateServerBinaryForOS(tmpDir, entry.Family, entry.OS)
	if !ok {
		return ResolvedEngine{}, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("extracted archive for %s does not contain expected %s server binary", key, entry.Family),
			nil,
		)
	}

	// Run OS preflight --version probe for native OS/arch before publishing.
	if entry.OS == runtime.GOOS && entry.Arch == runtime.GOARCH {
		probe, err := probeBinaryVersion(ctx, serverBin)
		if err != nil {
			return ResolvedEngine{}, err
		}
		if probe.Family != entry.Family {
			return ResolvedEngine{}, sandbox.NewExitError(
				sandbox.ExitRuntime,
				fmt.Sprintf("extracted archive family mismatch: expected %s, binary reported %s (%s)", entry.Family, probe.Family, probe.Version),
				nil,
			)
		}
	}

	// Replace any partial unverified destination directory before atomic rename.
	if _, err := os.Stat(finalDir); err == nil {
		if err := sandbox.RemoveAllWithRetry(finalDir); err != nil {
			return ResolvedEngine{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("clean stale engine directory %q", finalDir), err)
		}
	}
	if err := sandbox.RenameWithRetry(tmpDir, finalDir); err != nil {
		return ResolvedEngine{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("publish extracted engine %q", finalDir), err)
	}
	cleanupTmp = false

	marker := verifiedMarker{
		SchemaVersion: sandbox.StateSchemaVersion,
		Key:           key,
		Family:        entry.Family,
		Version:       entry.Version,
		OS:            entry.OS,
		Arch:          entry.Arch,
		SHA256:        wantSHA,
		VerifiedAt:    time.Now().UTC(),
	}
	markerBytes, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		return ResolvedEngine{}, sandbox.NewExitError(sandbox.ExitRuntime, "encode .verified sentinel", err)
	}
	markerBytes = append(markerBytes, '\n')
	if err := sandbox.AtomicWriteFile(filepath.Join(finalDir, verifiedSentinelName), markerBytes, 0o644); err != nil {
		return ResolvedEngine{}, sandbox.NewExitError(sandbox.ExitRuntime, "write .verified sentinel", err)
	}

	_ = sandbox.RemoveWithRetry(partPath)

	finalServerBin, _ := locateServerBinaryForOS(finalDir, entry.Family, entry.OS)
	finalClientBin, _ := locateClientBinaryForOS(finalDir, entry.Family, entry.OS)
	return ResolvedEngine{
		Spec: sandbox.EngineSpec{
			Family:  entry.Family,
			Version: entry.Version,
		},
		BaseDir:   finalDir,
		ServerBin: finalServerBin,
		ClientBin: finalClientBin,
		Source:    "downloaded",
		CacheKey:  key,
	}, nil
}

func (m *Manager) downloadResumable(ctx context.Context, rawURL, partPath string, expectedSize int64) error {
	for attempt := 0; attempt < 2; attempt++ {
		done, retryFromZero, err := m.downloadResumableAttempt(ctx, rawURL, partPath, expectedSize, attempt == 0)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		if !retryFromZero {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("download %q did not complete", rawURL), nil)
		}
	}
	return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("download %q failed after restarting from offset 0", rawURL), nil)
}

func (m *Manager) downloadResumableAttempt(
	ctx context.Context,
	rawURL, partPath string,
	expectedSize int64,
	allowResume bool,
) (done bool, retryFromZero bool, err error) {
	var existingSize int64
	if allowResume {
		if fi, statErr := os.Stat(partPath); statErr == nil && fi.Mode().IsRegular() {
			existingSize = fi.Size()
			if (expectedSize > 0 && existingSize > expectedSize) || existingSize > maxDownloadBytes {
				// Oversized or corrupt partial file: remove and start from offset 0.
				_ = sandbox.RemoveWithRetry(partPath)
				existingSize = 0
			}
		}
	} else {
		_ = sandbox.RemoveWithRetry(partPath)
		existingSize = 0
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false, false, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("build download request for %q", rawURL), err)
	}
	// Disable transparent content-encoding decoding so archive bytes match pinned SHA-256.
	req.Header.Set("Accept-Encoding", "identity")
	if existingSize > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", existingSize))
	}

	resp, err := m.httpClient().Do(req)
	if err != nil {
		return false, false, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("download engine archive from %q", rawURL), err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		if total, ok := parseContentRange416(resp.Header.Get("Content-Range")); ok {
			if total > 0 && existingSize == total {
				return true, false, nil
			}
		} else if expectedSize > 0 && existingSize == expectedSize {
			return true, false, nil
		}
		_ = sandbox.RemoveWithRetry(partPath)
		if allowResume {
			return false, true, nil
		}
		return false, false, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("download %q failed with HTTP 416 Range Not Satisfiable", rawURL),
			nil,
		)
	}

	var (
		f            *os.File
		remainingCap = maxDownloadBytes
	)
	switch resp.StatusCode {
	case http.StatusPartialContent:
		if existingSize == 0 {
			// We did not send a Range request; refuse unexpected partial content.
			_ = sandbox.RemoveWithRetry(partPath)
			return false, false, sandbox.NewExitError(
				sandbox.ExitRuntime,
				fmt.Sprintf("download %q returned unexpected HTTP 206 without a Range request", rawURL),
				nil,
			)
		}
		start, end, total, hasTotal, ok := parseContentRange206(resp.Header.Get("Content-Range"))
		if !ok || start != existingSize || end < start || (hasTotal && (end >= total || total > maxDownloadBytes)) {
			_ = sandbox.RemoveWithRetry(partPath)
			if allowResume {
				return false, true, nil
			}
			return false, false, sandbox.NewExitError(
				sandbox.ExitRuntime,
				fmt.Sprintf("download %q returned invalid or mismatched HTTP 206 Content-Range %q (expected start %d)", rawURL, resp.Header.Get("Content-Range"), existingSize),
				nil,
			)
		}
		remainingCap = maxDownloadBytes - existingSize
		f, err = os.OpenFile(partPath, os.O_WRONLY|os.O_APPEND, 0o644)
	case http.StatusOK:
		f, err = os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	default:
		return false, false, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("download %q failed with HTTP %d", rawURL, resp.StatusCode),
			nil,
		)
	}
	if err != nil {
		return false, false, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("open download staging file %q", partPath), err)
	}

	if remainingCap < 0 {
		_ = f.Close()
		_ = sandbox.RemoveWithRetry(partPath)
		return false, false, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("download %q exceeded maximum allowed size (%d bytes)", rawURL, maxDownloadBytes), nil)
	}

	lr := &io.LimitedReader{R: resp.Body, N: remainingCap + 1}
	n, copyErr := io.Copy(f, lr)
	if copyErr != nil {
		_ = f.Close()
		return false, false, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("write downloaded bytes to %q", partPath), copyErr)
	}
	if n > remainingCap {
		_ = f.Close()
		_ = sandbox.RemoveWithRetry(partPath)
		return false, false, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("download %q exceeded maximum allowed size (%d bytes)", rawURL, maxDownloadBytes),
			nil,
		)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return false, false, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("sync download staging file %q", partPath), err)
	}
	if err := f.Close(); err != nil {
		return false, false, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("close download staging file %q", partPath), err)
	}
	return true, false, nil
}

func parseContentRange206(hdr string) (start, end, total int64, hasTotal bool, ok bool) {
	m := contentRange206Pattern.FindStringSubmatch(strings.TrimSpace(hdr))
	if m == nil {
		return 0, 0, 0, false, false
	}
	s, err1 := strconv.ParseInt(m[1], 10, 64)
	e, err2 := strconv.ParseInt(m[2], 10, 64)
	if err1 != nil || err2 != nil || s < 0 || e < s {
		return 0, 0, 0, false, false
	}
	if m[3] == "*" {
		return s, e, 0, false, true
	}
	t, err3 := strconv.ParseInt(m[3], 10, 64)
	if err3 != nil || t <= e {
		return 0, 0, 0, false, false
	}
	return s, e, t, true, true
}

func parseContentRange416(hdr string) (total int64, ok bool) {
	m := contentRange416Pattern.FindStringSubmatch(strings.TrimSpace(hdr))
	if m == nil {
		return 0, false
	}
	t, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || t < 0 {
		return 0, false
	}
	return t, true
}

func verifyFileSHA256(filePath, wantHex string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("open %q for SHA-256 verification", filePath), err)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("hash %q for SHA-256 verification", filePath), err)
	}
	gotHex := hex.EncodeToString(h.Sum(nil))
	wantLower := strings.ToLower(strings.TrimSpace(wantHex))
	if len(gotHex) != len(wantLower) || subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantLower)) != 1 {
		return sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("archive SHA-256 mismatch for %q: got %s, expected %s", filepath.Base(filePath), gotHex, wantLower),
			nil,
		)
	}
	return nil
}

// ListInstalled returns all engine directories currently present under
// <cache>/engines/ (excluding staging .tmp-* directories), sorted by key.
func (m *Manager) ListInstalled() ([]InstalledEngine, error) {
	entries, err := os.ReadDir(m.Layout.EnginesDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "list installed engines", err)
	}

	out := make([]InstalledEngine, 0, len(entries))
	for _, de := range entries {
		if !de.IsDir() {
			continue
		}
		name := de.Name()
		if strings.Contains(name, ".tmp-") {
			continue
		}
		dir := filepath.Join(m.Layout.EnginesDir(), name)
		item, _ := readInstalledEngine(dir, name)
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// VerifyCached checks every cached engine under <cache>/engines/ for a valid
// .verified sentinel, expected server binary, and (for native OS/arch) a
// passing --version preflight probe.
func (m *Manager) VerifyCached() ([]InstalledEngine, error) {
	items, err := m.ListInstalled()
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	var failures []string
	for _, item := range items {
		if !item.Verified {
			failures = append(failures, fmt.Sprintf("%s: missing or invalid %s sentinel", item.Key, verifiedSentinelName))
			continue
		}
		binPath, ok := locateServerBinaryForOS(item.BaseDir, item.Family, item.OS)
		if !ok {
			failures = append(failures, fmt.Sprintf("%s: server binary missing", item.Key))
			continue
		}
		if item.OS == runtime.GOOS && item.Arch == runtime.GOARCH {
			probe, probeErr := probeBinaryVersion(ctx, binPath)
			if probeErr != nil {
				failures = append(failures, fmt.Sprintf("%s: %v", item.Key, probeErr))
				continue
			}
			if probe.Family != item.Family {
				failures = append(failures, fmt.Sprintf("%s: binary reported family %q, expected %q", item.Key, probe.Family, item.Family))
			}
		}
	}
	if len(failures) > 0 {
		return items, sandbox.NewExitError(
			sandbox.ExitIntegrity,
			fmt.Sprintf("cached engine verification failed: %s", strings.Join(failures, "; ")),
			nil,
		)
	}
	return items, nil
}

// RemoveCached removes all cached engines matching spec under Tier 3 locks,
// optionally pruning matching golden templates when pruneTemplates is true.
func (m *Manager) RemoveCached(spec sandbox.EngineSpec, pruneTemplates bool) error {
	validated, err := sandbox.ValidateEngineSpec(spec.String())
	if err != nil {
		return err
	}

	items, err := m.ListInstalled()
	if err != nil {
		return err
	}

	ctx := context.Background()
	var removed int
	for _, item := range items {
		if item.Family != validated.Family || !versionMatchesSpec(item.Version, validated.Version) {
			continue
		}
		lock, err := flock.Acquire(ctx, m.Layout.EngineLockPath(item.Key))
		if err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("acquire lock for engine removal %s", item.Key), err)
		}
		rmErr := sandbox.RemoveAllWithRetry(item.BaseDir)
		_ = lock.Release()
		if rmErr != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("remove cached engine %s", item.Key), rmErr)
		}
		removed++
	}

	if pruneTemplates {
		tplEntries, err := os.ReadDir(m.Layout.TemplatesDir())
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return sandbox.NewExitError(sandbox.ExitRuntime, "list golden templates for pruning", err)
		}
		for _, de := range tplEntries {
			if !de.IsDir() {
				continue
			}
			tplKey := de.Name()
			fam, ver, ok := parseTemplateKeyPrefix(tplKey)
			if !ok || fam != validated.Family || !versionMatchesSpec(ver, validated.Version) {
				continue
			}
			lock, err := flock.Acquire(ctx, m.Layout.TemplateLockPath(tplKey))
			if err != nil {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("acquire lock for template removal %s", tplKey), err)
			}
			rmErr := sandbox.RemoveAllWithRetry(filepath.Join(m.Layout.TemplatesDir(), tplKey))
			_ = lock.Release()
			if rmErr != nil {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("remove golden template %s", tplKey), rmErr)
			}
		}
	}

	if removed == 0 {
		return sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("no cached engine matching %s found", validated.String()),
			nil,
		)
	}
	return nil
}

func readInstalledEngine(dir, key string) (InstalledEngine, bool) {
	item := InstalledEngine{
		Key:     key,
		BaseDir: dir,
	}
	if fam, ver, goos, goarch, ok := parseEngineCacheKey(key); ok {
		item.Family = fam
		item.Version = ver
		item.OS = goos
		item.Arch = goarch
	}

	markerPath := filepath.Join(dir, verifiedSentinelName)
	data, err := os.ReadFile(markerPath)
	if err != nil {
		return item, false
	}
	var marker verifiedMarker
	if err := json.Unmarshal(data, &marker); err != nil {
		return item, false
	}
	if marker.Family == "" || marker.Version == "" || marker.OS == "" || marker.Arch == "" {
		return item, false
	}
	item.Family = marker.Family
	item.Version = marker.Version
	item.OS = marker.OS
	item.Arch = marker.Arch
	item.SHA256 = marker.SHA256
	item.Verified = true
	item.VerifiedAt = marker.VerifiedAt
	return item, true
}

func parseEngineCacheKey(key string) (family, version, goos, goarch string, ok bool) {
	parts := strings.Split(key, "-")
	if len(parts) < 4 {
		return "", "", "", "", false
	}
	family = parts[0]
	goarch = parts[len(parts)-1]
	goos = parts[len(parts)-2]
	version = strings.Join(parts[1:len(parts)-2], "-")
	if family == "" || version == "" || goos == "" || goarch == "" {
		return "", "", "", "", false
	}
	return family, version, goos, goarch, true
}

func parseTemplateKeyPrefix(key string) (family, version string, ok bool) {
	idx := strings.Index(key, "-lctn")
	if idx <= 0 {
		return "", "", false
	}
	prefix := key[:idx]
	dash := strings.IndexByte(prefix, '-')
	if dash <= 0 || dash+1 >= len(prefix) {
		return "", "", false
	}
	return prefix[:dash], prefix[dash+1:], true
}

// --- Pure-Go archive extraction with Zip-Slip & symlink/hardlink containment ---

func extractArchive(archivePath, format, destRoot string, symlinkFn func(string, string) error) error {
	if symlinkFn == nil {
		symlinkFn = os.Symlink
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "zip":
		return extractZip(archivePath, destRoot, symlinkFn)
	case "tar.gz", "tgz":
		f, err := os.Open(archivePath)
		if err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("open tar.gz archive %q", archivePath), err)
		}
		defer func() { _ = f.Close() }()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("decompress gzip archive %q", archivePath), err)
		}
		defer func() { _ = gz.Close() }()
		return extractBoundedTarStream(gz, destRoot, symlinkFn)
	case "tar.xz", "txz":
		f, err := os.Open(archivePath)
		if err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("open tar.xz archive %q", archivePath), err)
		}
		defer func() { _ = f.Close() }()
		xr, err := xz.NewReader(f)
		if err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("decompress xz archive %q", archivePath), err)
		}
		return extractBoundedTarStream(xr, destRoot, symlinkFn)
	default:
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unsupported archive format %q", format), nil)
	}
}

func extractBoundedTarStream(decomp io.Reader, destRoot string, symlinkFn func(string, string) error) error {
	// Bound the entire decompressed tar stream (including skipped entries under
	// mysql-test/ or docs/) so decompression bombs cannot exhaust CPU or disk.
	lr := &io.LimitedReader{R: decomp, N: maxArchiveExtractBytes + 1}
	err := extractTarStream(lr, destRoot, symlinkFn)
	if lr.N <= 0 {
		return sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("archive decompression stream exceeded maximum allowed size (%d bytes)", maxArchiveExtractBytes),
			nil,
		)
	}
	return err
}

func extractZip(archivePath, destRoot string, symlinkFn func(string, string) error) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("open zip archive %q", archivePath), err)
	}
	defer func() { _ = zr.Close() }()

	if len(zr.File) > maxArchiveEntries {
		return sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("zip archive contains %d entries (exceeds maximum %d)", len(zr.File), maxArchiveEntries),
			nil,
		)
	}

	// First pass: validate EVERY raw path BEFORE stripping/filtering, and detect
	// whether the archive uses a single top-level wrapper directory.
	wrapperPrefix := detectZipWrapperPrefix(zr.File)
	recordedSymlinks := make(map[string]string)
	var totalBytes int64

	for _, f := range zr.File {
		rawCleaned, err := validateRawArchivePath(f.Name)
		if err != nil {
			return err
		}
		if rawCleaned == "" {
			continue
		}

		relPath := stripArchivePrefix(rawCleaned, wrapperPrefix)
		if relPath == "" {
			continue
		}

		// Check symlinks BEFORE preserved-tree filtering so escaping symlinks
		// anywhere in the archive always fail closed.
		if f.Mode()&os.ModeSymlink != 0 {
			rc, err := f.Open()
			if err != nil {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("read zip symlink %q", f.Name), err)
			}
			linkBytes, readErr := io.ReadAll(io.LimitReader(rc, maxSymlinkTargetBytes+1))
			_ = rc.Close()
			if readErr != nil {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("read zip symlink target %q", f.Name), readErr)
			}
			if len(linkBytes) > maxSymlinkTargetBytes {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("zip symlink target %q exceeds maximum length", f.Name), nil)
			}
			linkTarget := string(linkBytes)
			if err := validateSymlinkContainment(destRoot, relPath, linkTarget); err != nil {
				return err
			}
			if !shouldKeepArchivePath(relPath) {
				continue
			}
			targetPath, err := containedDestPath(destRoot, relPath)
			if err != nil {
				return err
			}
			if err := ensureSafeParentDir(destRoot, targetPath, recordedSymlinks); err != nil {
				return err
			}
			_ = os.Remove(targetPath)
			if err := symlinkFn(linkTarget, targetPath); err != nil {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("create symlink %q -> %q", relPath, linkTarget), err)
			}
			recordedSymlinks[relPath] = linkTarget
			continue
		}

		if !shouldKeepArchivePath(relPath) {
			continue
		}

		targetPath, err := containedDestPath(destRoot, relPath)
		if err != nil {
			return err
		}

		if f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/") {
			if err := ensureSafeDir(destRoot, targetPath, recordedSymlinks); err != nil {
				return err
			}
			continue
		}

		if err := ensureSafeParentDir(destRoot, targetPath, recordedSymlinks); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("open zip entry %q", f.Name), err)
		}
		n, copyErr := writeExtractedFile(targetPath, rc, sanitizeFileMode(f.Mode(), relPath), maxArchiveExtractBytes-totalBytes)
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
		delete(recordedSymlinks, relPath)
		totalBytes += n
	}

	return verifyExtractedSymlinkChains(destRoot, recordedSymlinks)
}

func extractTarStream(r io.Reader, destRoot string, symlinkFn func(string, string) error) error {
	tr := tar.NewReader(r)
	recordedSymlinks := make(map[string]string)
	var (
		wrapperPrefix  string
		wrapperDecided bool
		totalBytes     int64
		entryCount     int
	)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, "read tar archive entry", err)
		}

		// Skip PAX extended headers; tar.Reader already merges them onto entries.
		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader ||
			hdr.Typeflag == tar.TypeGNULongName || hdr.Typeflag == tar.TypeGNULongLink {
			continue
		}

		entryCount++
		if entryCount > maxArchiveEntries {
			return sandbox.NewExitError(
				sandbox.ExitRuntime,
				fmt.Sprintf("tar archive entry count exceeded maximum %d", maxArchiveEntries),
				nil,
			)
		}

		rawCleaned, err := validateRawArchivePath(hdr.Name)
		if err != nil {
			return err
		}
		if rawCleaned == "" {
			continue
		}

		if !wrapperDecided {
			wrapperDecided = true
			firstSeg := firstPathSegment(rawCleaned)
			if _, isRoot := preservedRootDirs[firstSeg]; !isRoot {
				if _, isSkip := skippedRootDirs[firstSeg]; !isSkip {
					// Single archive wrapper directory (e.g. "mysql-8.4.4-linux-glibc2.28-x86_64").
					if strings.Contains(rawCleaned, "/") || hdr.Typeflag == tar.TypeDir {
						wrapperPrefix = firstSeg
					}
				}
			}
		}

		relPath := stripArchivePrefix(rawCleaned, wrapperPrefix)
		if relPath == "" {
			continue
		}

		switch hdr.Typeflag {
		case tar.TypeSymlink:
			// Validate symlink containment BEFORE preserved-tree filter.
			if err := validateSymlinkContainment(destRoot, relPath, hdr.Linkname); err != nil {
				return err
			}
			if !shouldKeepArchivePath(relPath) {
				continue
			}
			targetPath, err := containedDestPath(destRoot, relPath)
			if err != nil {
				return err
			}
			if err := ensureSafeParentDir(destRoot, targetPath, recordedSymlinks); err != nil {
				return err
			}
			_ = os.Remove(targetPath)
			if err := symlinkFn(hdr.Linkname, targetPath); err != nil {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("create symlink %q -> %q", relPath, hdr.Linkname), err)
			}
			recordedSymlinks[relPath] = hdr.Linkname

		case tar.TypeLink:
			// Validate hardlink target BEFORE preserved-tree filter.
			linkRaw, err := validateRawArchivePath(hdr.Linkname)
			if err != nil {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unsafe tar hardlink target %q for %q", hdr.Linkname, hdr.Name), err)
			}
			linkRel := stripArchivePrefix(linkRaw, wrapperPrefix)
			if linkRel == "" {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("empty tar hardlink target for %q", hdr.Name), nil)
			}
			linkTargetPath, err := containedDestPath(destRoot, linkRel)
			if err != nil {
				return err
			}
			if !shouldKeepArchivePath(relPath) {
				continue
			}
			// Hardlink target MUST stay strictly inside destRoot without traversing
			// any symlink ancestor AND must already exist as a regular file.
			if err := verifyExistingSafeParentDir(destRoot, linkTargetPath, recordedSymlinks); err != nil {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unsafe tar hardlink target parent for %q -> %q", relPath, linkRel), err)
			}
			if _, isSym := recordedSymlinks[linkRel]; isSym {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("refusing tar hardlink %q targeting symlink %q", relPath, linkRel), nil)
			}
			lfi, lstatErr := os.Lstat(linkTargetPath)
			if lstatErr != nil || !lfi.Mode().IsRegular() {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("refusing tar hardlink %q targeting missing or non-regular entry %q", relPath, linkRel), lstatErr)
			}
			targetPath, err := containedDestPath(destRoot, relPath)
			if err != nil {
				return err
			}
			if err := ensureSafeParentDir(destRoot, targetPath, recordedSymlinks); err != nil {
				return err
			}
			_ = os.Remove(targetPath)
			if err := os.Link(linkTargetPath, targetPath); err != nil {
				if runtime.GOOS == "windows" && (errors.Is(err, os.ErrPermission) || errors.Is(err, errors.ErrUnsupported)) {
					srcFile, openErr := os.Open(linkTargetPath)
					if openErr != nil {
						return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("open verified hardlink source %q", linkRel), openErr)
					}
					n, copyErr := writeExtractedFile(targetPath, srcFile, sanitizeFileMode(lfi.Mode(), relPath), maxArchiveExtractBytes-totalBytes)
					_ = srcFile.Close()
					if copyErr != nil {
						return copyErr
					}
					totalBytes += n
				} else {
					return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("create hardlink %q -> %q", relPath, linkRel), err)
				}
			}
			delete(recordedSymlinks, relPath)

		case tar.TypeDir:
			if !shouldKeepArchivePath(relPath) {
				continue
			}
			targetPath, err := containedDestPath(destRoot, relPath)
			if err != nil {
				return err
			}
			if err := ensureSafeDir(destRoot, targetPath, recordedSymlinks); err != nil {
				return err
			}

		case tar.TypeReg, tar.TypeRegA:
			if !shouldKeepArchivePath(relPath) {
				continue
			}
			targetPath, err := containedDestPath(destRoot, relPath)
			if err != nil {
				return err
			}
			if err := ensureSafeParentDir(destRoot, targetPath, recordedSymlinks); err != nil {
				return err
			}
			n, err := writeExtractedFile(targetPath, tr, sanitizeFileMode(os.FileMode(hdr.Mode), relPath), maxArchiveExtractBytes-totalBytes)
			if err != nil {
				return err
			}
			delete(recordedSymlinks, relPath)
			totalBytes += n

		default:
			return sandbox.NewExitError(
				sandbox.ExitRuntime,
				fmt.Sprintf("refusing unsupported tar entry type %q for %q", string(hdr.Typeflag), hdr.Name),
				nil,
			)
		}
	}

	return verifyExtractedSymlinkChains(destRoot, recordedSymlinks)
}

// verifyExtractedSymlinkChains walks every symlink under destRoot (merging
// on-disk symlinks discovered via WalkDir+Readlink with recordedSymlinks) and
// resolves each symlink iteratively hop-by-hop up to maxSymlinkHops. Any
// absolute hop, intermediate or final escape above destRoot, ".." component
// following a symlink hop, or symlink loop fails closed with ExitRuntime (1).
func verifyExtractedSymlinkChains(destRoot string, recordedSymlinks map[string]string) error {
	symlinks := make(map[string]string, len(recordedSymlinks))
	for rel, target := range recordedSymlinks {
		cleanRel := path.Clean(strings.ReplaceAll(rel, `\`, "/"))
		if cleanRel != "." && cleanRel != "" {
			symlinks[cleanRel] = target
		}
	}

	err := filepath.WalkDir(destRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == destRoot {
			return nil
		}
		if d.Type()&os.ModeSymlink == 0 {
			return nil
		}
		rel, err := filepath.Rel(destRoot, p)
		if err != nil {
			return err
		}
		target, err := os.Readlink(p)
		if err != nil {
			return err
		}
		symlinks[path.Clean(filepath.ToSlash(rel))] = target
		return nil
	})
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "walk extracted directory for symlink containment check", err)
	}

	if len(symlinks) == 0 {
		return nil
	}

	keys := make([]string, 0, len(symlinks))
	for k := range symlinks {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, startRel := range keys {
		if err := resolveSymlinkChainHopByHop(destRoot, startRel, symlinks[startRel], symlinks); err != nil {
			return err
		}
	}
	return nil
}

func resolveSymlinkChainHopByHop(destRoot, startRel, startTarget string, symlinks map[string]string) error {
	startTokens, err := validateAndSplitSymlinkTarget(startRel, startTarget)
	if err != nil {
		return err
	}

	var curParts []string
	if dir := path.Dir(startRel); dir != "." && dir != "" {
		curParts = strings.Split(dir, "/")
	}

	queue := append([]string(nil), startTokens...)
	hops := 0

	for len(queue) > 0 {
		seg := queue[0]
		queue = queue[1:]

		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(curParts) == 0 {
				return sandbox.NewExitError(
					sandbox.ExitRuntime,
					fmt.Sprintf("refusing chained symlink %q -> %q escaping extraction root", startRel, startTarget),
					nil,
				)
			}
			curParts = curParts[:len(curParts)-1]
			continue
		}

		curParts = append(curParts, seg)
		candidateRel := strings.Join(curParts, "/")

		nextTarget, isSym := lookupExtractedSymlink(destRoot, candidateRel, symlinks)
		if !isSym {
			continue
		}

		// Reject any ".." segment after traversing through another symlink.
		for _, rem := range queue {
			if rem == ".." {
				return sandbox.NewExitError(
					sandbox.ExitRuntime,
					fmt.Sprintf("refusing symlink chain %q -> %q containing '..' after symlink %q", startRel, startTarget, candidateRel),
					nil,
				)
			}
		}

		hops++
		if hops > maxSymlinkHops {
			return sandbox.NewExitError(
				sandbox.ExitRuntime,
				fmt.Sprintf("refusing symlink loop or excessive depth (> %d hops) starting at %q", maxSymlinkHops, startRel),
				nil,
			)
		}

		nextTokens, err := validateAndSplitSymlinkTarget(candidateRel, nextTarget)
		if err != nil {
			return err
		}

		// Replace the symlink leaf with its target tokens relative to its parent directory.
		curParts = curParts[:len(curParts)-1]
		newQueue := make([]string, 0, len(nextTokens)+len(queue))
		newQueue = append(newQueue, nextTokens...)
		newQueue = append(newQueue, queue...)
		queue = newQueue
	}

	// Verify final resolved location remains strictly inside destRoot.
	finalPath := destRoot
	if len(curParts) > 0 {
		finalPath = filepath.Join(destRoot, filepath.FromSlash(strings.Join(curParts, "/")))
	}
	if !isContainedPath(destRoot, finalPath) {
		return sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("refusing chained symlink %q -> %q resolving outside extraction root", startRel, startTarget),
			nil,
		)
	}
	return nil
}

func validateAndSplitSymlinkTarget(relPath, target string) ([]string, error) {
	if strings.TrimSpace(target) == "" {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("empty symlink target for %q", relPath), nil)
	}
	if strings.ContainsRune(target, '\x00') {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unsafe NUL byte in symlink target for %q", relPath), nil)
	}
	norm := strings.ReplaceAll(target, `\`, "/")
	if strings.HasPrefix(norm, "/") || filepath.IsAbs(target) || hasWindowsDrivePrefix(norm) {
		return nil, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("refusing absolute symlink target %q for %q", target, relPath),
			nil,
		)
	}
	return strings.Split(norm, "/"), nil
}

func lookupExtractedSymlink(destRoot, relSlash string, symlinks map[string]string) (string, bool) {
	if target, ok := symlinks[relSlash]; ok {
		return target, true
	}
	diskPath := filepath.Join(destRoot, filepath.FromSlash(relSlash))
	fi, err := os.Lstat(diskPath)
	if err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if target, rerr := os.Readlink(diskPath); rerr == nil {
			return target, true
		}
	}
	return "", false
}

func detectZipWrapperPrefix(files []*zip.File) string {
	var candidate string
	for _, f := range files {
		norm := strings.ReplaceAll(f.Name, `\`, "/")
		norm = strings.TrimPrefix(norm, "./")
		norm = strings.Trim(norm, "/")
		if norm == "" {
			continue
		}
		first := firstPathSegment(norm)
		if first == "" || first == "." || first == ".." {
			return ""
		}
		if _, isRoot := preservedRootDirs[first]; isRoot {
			return ""
		}
		if _, isSkip := skippedRootDirs[first]; isSkip {
			return ""
		}
		if candidate == "" {
			candidate = first
		} else if candidate != first {
			return ""
		}
	}
	return candidate
}

// validateRawArchivePath validates a raw tar/zip path BEFORE any wrapper strip
// or preserved-tree skip, rejecting absolute paths, Windows drive prefixes,
// NUL bytes, and any ".." traversal component.
func validateRawArchivePath(raw string) (string, error) {
	if strings.ContainsRune(raw, '\x00') {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unsafe archive path containing NUL byte: %q", raw), nil)
	}
	norm := strings.ReplaceAll(raw, `\`, "/")
	if strings.HasPrefix(norm, "/") || hasWindowsDrivePrefix(norm) {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unsafe absolute archive path %q", raw), nil)
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unsafe path traversal in archive entry %q", raw), nil)
		}
	}
	cleaned := path.Clean(norm)
	if cleaned == "." || cleaned == "" {
		return "", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unsafe archive path escaping extraction root: %q", raw), nil)
	}
	return cleaned, nil
}

func validateSymlinkContainment(destRoot, relPath, linkTarget string) error {
	if strings.TrimSpace(linkTarget) == "" {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("empty symlink target for %q", relPath), nil)
	}
	if strings.ContainsRune(linkTarget, '\x00') {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unsafe NUL byte in symlink target for %q", relPath), nil)
	}
	normTarget := strings.ReplaceAll(linkTarget, `\`, "/")
	if strings.HasPrefix(normTarget, "/") || filepath.IsAbs(linkTarget) || hasWindowsDrivePrefix(normTarget) {
		return sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("refusing absolute symlink target %q for %q", linkTarget, relPath),
			nil,
		)
	}

	linkDir := path.Dir(relPath)
	var resolved string
	if linkDir == "." {
		resolved = path.Clean(normTarget)
	} else {
		resolved = path.Clean(linkDir + "/" + normTarget)
	}
	if resolved == ".." || strings.HasPrefix(resolved, "../") || strings.HasPrefix(resolved, "/") {
		return sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("refusing symlink %q -> %q escaping extraction root", relPath, linkTarget),
			nil,
		)
	}

	targetPath, err := containedDestPath(destRoot, relPath)
	if err != nil {
		return err
	}
	fullResolved := filepath.Clean(filepath.Join(filepath.Dir(targetPath), filepath.FromSlash(normTarget)))
	if !isContainedPath(destRoot, fullResolved) {
		return sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("refusing symlink %q -> %q resolving outside extraction root", relPath, linkTarget),
			nil,
		)
	}
	return nil
}

func stripArchivePrefix(cleaned, wrapperPrefix string) string {
	if wrapperPrefix == "" {
		return cleaned
	}
	if cleaned == wrapperPrefix {
		return ""
	}
	if strings.HasPrefix(cleaned, wrapperPrefix+"/") {
		return strings.TrimPrefix(cleaned, wrapperPrefix+"/")
	}
	return cleaned
}

func firstPathSegment(p string) string {
	if idx := strings.IndexByte(p, '/'); idx >= 0 {
		return p[:idx]
	}
	return p
}

// shouldKeepArchivePath implements the preserved-tree allowlist:
// keep bin/, lib/, lib64/, share/, scripts/; skip mysql-test/, sql-bench/,
// man/, docs/, *.pdb, and *-debug(.exe).
func shouldKeepArchivePath(relPath string) bool {
	if relPath == "" {
		return false
	}
	first := strings.ToLower(firstPathSegment(relPath))
	if _, skip := skippedRootDirs[first]; skip {
		return false
	}
	if _, keep := preservedRootDirs[first]; !keep {
		return false
	}
	base := strings.ToLower(path.Base(relPath))
	if strings.HasSuffix(base, ".pdb") ||
		strings.HasSuffix(base, "-debug") ||
		strings.HasSuffix(base, "-debug.exe") {
		return false
	}
	return true
}

func containedDestPath(destRoot, relPath string) (string, error) {
	full := filepath.Clean(filepath.Join(destRoot, filepath.FromSlash(relPath)))
	if !isContainedPath(destRoot, full) {
		return "", sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("archive path %q escapes extraction root", relPath),
			nil,
		)
	}
	return full, nil
}

func isContainedPath(root, target string) bool {
	absRoot, err1 := filepath.Abs(filepath.Clean(root))
	absTarget, err2 := filepath.Abs(filepath.Clean(target))
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

func hasWindowsDrivePrefix(p string) bool {
	if len(p) < 2 || p[1] != ':' {
		return false
	}
	c := p[0]
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func ensureSafeParentDir(destRoot, targetPath string, recordedSymlinks map[string]string) error {
	return ensureSafeDir(destRoot, filepath.Dir(targetPath), recordedSymlinks)
}

func ensureSafeDir(destRoot, dirPath string, recordedSymlinks map[string]string) error {
	if !isContainedPath(destRoot, dirPath) {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("directory %q escapes extraction root", dirPath), nil)
	}
	rel, err := filepath.Rel(destRoot, dirPath)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("resolve relative directory %q", dirPath), err)
	}
	if rel == "." {
		return nil
	}
	cur := destRoot
	var relParts []string
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		relParts = append(relParts, seg)
		if _, isSym := recordedSymlinks[strings.Join(relParts, "/")]; isSym {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("refusing extraction through symlink directory component %q", cur), nil)
		}
		fi, err := os.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("refusing extraction through symlink directory component %q", cur), nil)
			}
			if !fi.IsDir() {
				return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("extraction path %q exists and is not a directory", cur), nil)
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("inspect extraction directory %q", cur), err)
		}
		if err := os.Mkdir(cur, 0o755); err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("create extraction directory %q", cur), err)
		}
	}
	return nil
}

// verifyExistingSafeParentDir inspects every existing ancestor directory of
// targetPath strictly inside destRoot without creating directories, rejecting
// missing components, symlinks, and non-directories.
func verifyExistingSafeParentDir(destRoot, targetPath string, recordedSymlinks map[string]string) error {
	dirPath := filepath.Dir(targetPath)
	if !isContainedPath(destRoot, dirPath) {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("directory %q escapes extraction root", dirPath), nil)
	}
	rel, err := filepath.Rel(destRoot, dirPath)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("resolve relative directory %q", dirPath), err)
	}
	if rel == "." {
		return nil
	}
	cur := destRoot
	var relParts []string
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		relParts = append(relParts, seg)
		if _, isSym := recordedSymlinks[strings.Join(relParts, "/")]; isSym {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("refusing hardlink through symlink directory component %q", cur), nil)
		}
		fi, err := os.Lstat(cur)
		if err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("hardlink target ancestor %q missing or unreadable", cur), err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("refusing hardlink through symlink directory component %q", cur), nil)
		}
		if !fi.IsDir() {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("hardlink target ancestor %q is not a directory", cur), nil)
		}
	}
	return nil
}

func sanitizeFileMode(mode os.FileMode, relPath string) os.FileMode {
	perm := mode.Perm()
	if perm == 0 {
		first := strings.ToLower(firstPathSegment(relPath))
		if first == "bin" || first == "scripts" {
			return 0o755
		}
		return 0o644
	}
	// Strip SUID/SGID/sticky bits; ensure owner read/write so later cleanup succeeds.
	perm |= 0o600
	return perm & 0o755
}

func writeExtractedFile(dstPath string, src io.Reader, mode os.FileMode, remainingBudget int64) (int64, error) {
	if remainingBudget <= 0 {
		return 0, sandbox.NewExitError(sandbox.ExitRuntime, "archive extraction exceeded maximum allowed size", nil)
	}
	// Remove any pre-existing entry (including a duplicate symlink in the
	// archive) and open with O_EXCL so extraction never follows a symlink target.
	if _, err := os.Lstat(dstPath); err == nil {
		if rmErr := os.Remove(dstPath); rmErr != nil {
			return 0, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("replace existing extracted file %q", dstPath), rmErr)
		}
	}
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return 0, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("create extracted file %q", dstPath), err)
	}
	lr := &io.LimitedReader{R: src, N: remainingBudget + 1}
	n, err := io.Copy(f, lr)
	if err != nil {
		_ = f.Close()
		return n, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("write extracted file %q", dstPath), err)
	}
	if n > remainingBudget {
		_ = f.Close()
		return n, sandbox.NewExitError(sandbox.ExitRuntime, "archive extraction exceeded maximum allowed size", nil)
	}
	if err := f.Close(); err != nil {
		return n, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("close extracted file %q", dstPath), err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(dstPath, mode)
	}
	return n, nil
}

func compareSemver(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		var va, vb int
		if i < len(pa) {
			va, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			vb, _ = strconv.Atoi(pb[i])
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func isTruthyEnv(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
