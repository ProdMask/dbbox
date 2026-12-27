package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	maxUnixSocketPathLen = 99  // Strict < 100 guard for macOS 104-byte AF_UNIX sun_path limit.
	maxWinDataDirWarnLen = 100 // Warn when Windows datadir length exceeds 100 bytes.
)

// Layout holds resolved root directories for cached binaries/templates,
// persistent instance state, and short-path runtime sockets.
type Layout struct {
	CacheDir   string
	StateDir   string
	RuntimeDir string
}

// ResolveLayout resolves CacheDir, StateDir, and RuntimeDir from explicit
// Options, environment variables (DBBOX_HOME / PRODMASK_SANDBOX_HOME and
// DBBOX_CACHE / PRODMASK_SANDBOX_CACHE), and platform defaults.
func ResolveLayout(opts Options) (Layout, error) {
	return resolveLayout(opts, runtime.GOOS, os.Getenv, os.UserHomeDir, os.Geteuid())
}

func resolveLayout(
	opts Options,
	goos string,
	getenv func(string) string,
	userHomeDir func() (string, error),
	euid int,
) (Layout, error) {
	var (
		layout   Layout
		homeOnce bool
		homeVal  string
		homeErr  error
	)
	getHome := func() (string, error) {
		if !homeOnce {
			homeVal, homeErr = userHomeDir()
			homeOnce = true
		}
		return homeVal, homeErr
	}

	unifiedHome := firstNonEmpty(getenv("DBBOX_HOME"), getenv("PRODMASK_SANDBOX_HOME"))
	cacheOverride := firstNonEmpty(getenv("DBBOX_CACHE"), getenv("PRODMASK_SANDBOX_CACHE"))

	// Resolve CacheDir lazily so explicit Options or env overrides never require HOME/USERPROFILE.
	switch {
	case opts.CacheDir != "":
		layout.CacheDir = opts.CacheDir
	case cacheOverride != "":
		layout.CacheDir = cacheOverride
	case unifiedHome != "":
		layout.CacheDir = filepath.Join(unifiedHome, "cache")
	case goos == "windows":
		localAppData := getenv("LOCALAPPDATA")
		if localAppData == "" {
			home, err := getHome()
			if err != nil {
				return Layout{}, fmt.Errorf("resolve Windows home directory: %w", err)
			}
			localAppData = filepath.Join(home, "AppData", "Local")
		}
		layout.CacheDir = filepath.Join(localAppData, "dbbox", "cache")
	case goos == "darwin":
		home, err := getHome()
		if err != nil {
			return Layout{}, fmt.Errorf("resolve macOS home directory: %w", err)
		}
		layout.CacheDir = filepath.Join(home, "Library", "Caches", "dbbox")
	default:
		if xdgCache := getenv("XDG_CACHE_HOME"); xdgCache != "" {
			layout.CacheDir = filepath.Join(xdgCache, "dbbox")
		} else {
			home, err := getHome()
			if err != nil {
				return Layout{}, fmt.Errorf("resolve user home directory: %w", err)
			}
			layout.CacheDir = filepath.Join(home, ".cache", "dbbox")
		}
	}

	// Resolve StateDir lazily (Linux uses XDG_DATA_HOME / ~/.local/share/dbbox).
	switch {
	case opts.StateDir != "":
		layout.StateDir = opts.StateDir
	case unifiedHome != "":
		layout.StateDir = filepath.Join(unifiedHome, "s")
	case goos == "windows":
		localAppData := getenv("LOCALAPPDATA")
		if localAppData == "" {
			home, err := getHome()
			if err != nil {
				return Layout{}, fmt.Errorf("resolve Windows home directory: %w", err)
			}
			localAppData = filepath.Join(home, "AppData", "Local")
		}
		layout.StateDir = filepath.Join(localAppData, "dbbox", "s")
	case goos == "darwin":
		home, err := getHome()
		if err != nil {
			return Layout{}, fmt.Errorf("resolve macOS home directory: %w", err)
		}
		layout.StateDir = filepath.Join(home, "Library", "Application Support", "dbbox")
	default:
		if xdgData := getenv("XDG_DATA_HOME"); xdgData != "" {
			layout.StateDir = filepath.Join(xdgData, "dbbox")
		} else {
			home, err := getHome()
			if err != nil {
				return Layout{}, fmt.Errorf("resolve user home directory: %w", err)
			}
			layout.StateDir = filepath.Join(home, ".local", "share", "dbbox")
		}
	}

	// Resolve RuntimeDir.
	switch {
	case opts.RuntimeDir != "":
		layout.RuntimeDir = opts.RuntimeDir
	case goos == "windows":
		layout.RuntimeDir = layout.StateDir
	case goos == "darwin":
		if tmpDir := getenv("TMPDIR"); tmpDir != "" {
			layout.RuntimeDir = filepath.Join(tmpDir, "dbbox")
		} else {
			layout.RuntimeDir = fmt.Sprintf("/tmp/dbbox-%d", euid)
		}
	default:
		if xdgRuntime := getenv("XDG_RUNTIME_DIR"); xdgRuntime != "" {
			layout.RuntimeDir = filepath.Join(xdgRuntime, "dbbox")
		} else {
			layout.RuntimeDir = fmt.Sprintf("/tmp/dbbox-%d", euid)
		}
	}

	layout.CacheDir = filepath.Clean(layout.CacheDir)
	layout.StateDir = filepath.Clean(layout.StateDir)
	layout.RuntimeDir = filepath.Clean(layout.RuntimeDir)
	return layout, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// GlobalLockPath returns the Tier 1 global lockfile path.
func (l Layout) GlobalLockPath() string {
	return filepath.Join(l.StateDir, "global.lock")
}

// NamesPath returns the path to names.json.
func (l Layout) NamesPath() string {
	return filepath.Join(l.StateDir, "names.json")
}

// PortsPath returns the path to ports.json.
func (l Layout) PortsPath() string {
	return filepath.Join(l.StateDir, "ports.json")
}

// EngineLockPath returns the Tier 3 lockfile path for a cached engine key.
func (l Layout) EngineLockPath(key string) string {
	return filepath.Join(l.CacheDir, "locks", "engine-"+key+".lock")
}

// TemplateLockPath returns the Tier 3 lockfile path for a golden template key.
func (l Layout) TemplateLockPath(key string) string {
	return filepath.Join(l.CacheDir, "locks", "tpl-"+key+".lock")
}

// EnginesDir returns the root directory of verified extracted engine binaries.
func (l Layout) EnginesDir() string {
	return filepath.Join(l.CacheDir, "engines")
}

// TemplatesDir returns the root directory of pre-initialized golden datadirs.
func (l Layout) TemplatesDir() string {
	return filepath.Join(l.CacheDir, "templates")
}

// DownloadsDir returns the staging directory for resumable archive downloads.
func (l Layout) DownloadsDir() string {
	return filepath.Join(l.CacheDir, "downloads")
}

// InstanceDir returns the root directory for an 8-char instance ID.
func (l Layout) InstanceDir(id string) string {
	return filepath.Join(l.StateDir, "i", id)
}

// InstanceLockPath returns the Tier 2 lockfile path for an instance.
func (l Layout) InstanceLockPath(id string) string {
	return filepath.Join(l.InstanceDir(id), "instance.lock")
}

// InstanceJSONPath returns the path to instance.json for an instance.
func (l Layout) InstanceJSONPath(id string) string {
	return filepath.Join(l.InstanceDir(id), "instance.json")
}

// RuntimeJSONPath returns the path to runtime.json for an instance.
func (l Layout) RuntimeJSONPath(id string) string {
	return filepath.Join(l.InstanceDir(id), "runtime.json")
}

// CredentialsPath returns the path to owner-only credentials.json for an instance.
func (l Layout) CredentialsPath(id string) string {
	return filepath.Join(l.InstanceDir(id), "credentials.json")
}

// ControlTokenPath returns the path to owner-only ctrl.token for an instance.
func (l Layout) ControlTokenPath(id string) string {
	return filepath.Join(l.InstanceDir(id), "ctrl.token")
}

// OwnerIDPath returns the path to owner-only owner.id for an instance.
func (l Layout) OwnerIDPath(id string) string {
	return filepath.Join(l.InstanceDir(id), "owner.id")
}

// RestoreIntentPath returns the path to restore.intent.json for an instance.
func (l Layout) RestoreIntentPath(id string) string {
	return filepath.Join(l.InstanceDir(id), "restore.intent.json")
}

// DataDir returns the live database datadir path for an instance.
func (l Layout) DataDir(id string) string {
	return filepath.Join(l.InstanceDir(id), "data")
}

// SnapshotsDir returns the root snapshots directory for an instance.
func (l Layout) SnapshotsDir(id string) string {
	return filepath.Join(l.InstanceDir(id), "snapshots")
}

// SnapshotDir returns the directory for a named snapshot of an instance.
func (l Layout) SnapshotDir(id, snapName string) string {
	return filepath.Join(l.SnapshotsDir(id), snapName)
}

// SnapshotMetaPath returns the path to snapshot.json for a named snapshot.
func (l Layout) SnapshotMetaPath(id, snapName string) string {
	return filepath.Join(l.SnapshotDir(id, snapName), "snapshot.json")
}

// LogsDir returns the logs directory for an instance.
func (l Layout) LogsDir(id string) string {
	return filepath.Join(l.InstanceDir(id), "logs")
}

// ErrorLogPath returns the daemon error log path for an instance.
func (l Layout) ErrorLogPath(id string) string {
	return filepath.Join(l.LogsDir(id), "error.log")
}

// SupervisorLogPath returns the supervisor audit log path for an instance.
func (l Layout) SupervisorLogPath(id string) string {
	return filepath.Join(l.LogsDir(id), "supervisor.log")
}

// LoadLogPath returns the owner-only SQL load log path for an instance.
func (l Layout) LoadLogPath(id string) string {
	return filepath.Join(l.LogsDir(id), "load.log")
}

// TmpDir returns the private tmpdir for an instance.
func (l Layout) TmpDir(id string) string {
	return filepath.Join(l.InstanceDir(id), "tmp")
}

// EmptyDir returns the empty read-only directory used for MariaDB --secure-file-priv.
func (l Layout) EmptyDir(id string) string {
	return filepath.Join(l.InstanceDir(id), "empty")
}

// SocketPath returns the Unix domain socket path for a database instance under
// <RuntimeDir>/s/<id>.sock on Unix platforms (or "" on Windows). It enforces
// len(path) < 100 to avoid the macOS 104-byte AF_UNIX sun_path limit, falling
// back to /tmp/dbbox-<uid>/s/<id>.sock with both base and s/ directories
// verified via EnsureOwnerOnlyDir and VerifyNoSymlinkDir.
func (l Layout) SocketPath(id string) (string, error) {
	return l.unixSocketPath("s", id)
}

// ControlSocketPath returns the Unix domain socket path for supervisor IPC
// under <RuntimeDir>/c/<id>.sock on Unix platforms (or "" on Windows),
// enforcing the same <100-byte AF_UNIX limit and non-symlink directory checks
// with fallback to /tmp/dbbox-<uid>/c/<id>.sock.
func (l Layout) ControlSocketPath(id string) (string, error) {
	return l.unixSocketPath("c", id)
}

func (l Layout) unixSocketPath(subdir, id string) (string, error) {
	if runtime.GOOS == "windows" {
		return "", nil
	}
	baseDir, sockDir, sockPath, err := selectUnixSocketPath(l.RuntimeDir, subdir, id, os.Geteuid())
	if err != nil {
		return "", err
	}
	if err := EnsureOwnerOnlyDir(baseDir); err != nil {
		return "", fmt.Errorf("prepare socket base directory %q: %w", baseDir, err)
	}
	if err := VerifyNoSymlinkDir(baseDir); err != nil {
		return "", fmt.Errorf("verify socket base directory %q: %w", baseDir, err)
	}
	if err := EnsureOwnerOnlyDir(sockDir); err != nil {
		return "", fmt.Errorf("prepare socket directory %q: %w", sockDir, err)
	}
	if err := VerifyNoSymlinkDir(sockDir); err != nil {
		return "", fmt.Errorf("verify socket directory %q: %w", sockDir, err)
	}
	return sockPath, nil
}

func selectUnixSocketPath(runtimeDir, subdir, id string, euid int) (baseDir, sockDir, sockPath string, err error) {
	if runtimeDir != "" {
		candDir := filepath.Join(runtimeDir, subdir)
		candSock := filepath.Join(candDir, id+".sock")
		if len(candSock) <= maxUnixSocketPathLen {
			return runtimeDir, candDir, candSock, nil
		}
	}
	fbBase := fmt.Sprintf("/tmp/dbbox-%d", euid)
	fbDir := filepath.Join(fbBase, subdir)
	fbSock := filepath.Join(fbDir, id+".sock")
	if len(fbSock) > maxUnixSocketPathLen {
		return "", "", "", fmt.Errorf("unix socket path %q exceeds %d bytes", fbSock, maxUnixSocketPathLen)
	}
	return fbBase, fbDir, fbSock, nil
}

// ProbeFSCaseSensitive probes the actual filesystem hosting dir by creating
// PmCase-<rand> and testing whether pmcase-<rand> resolves to it.
func ProbeFSCaseSensitive(dir string) (bool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, fmt.Errorf("prepare directory %q for case-sensitivity probe: %w", dir, err)
	}
	suffix, err := randomHexBytes(6)
	if err != nil {
		return false, fmt.Errorf("generate case probe suffix: %w", err)
	}

	upperPath := filepath.Join(dir, "PmCase-"+suffix)
	lowerPath := filepath.Join(dir, "pmcase-"+suffix)

	f, err := os.OpenFile(upperPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return false, fmt.Errorf("create case probe file %q: %w", upperPath, err)
	}
	_ = f.Close()
	defer func() { _ = RemoveWithRetry(upperPath) }()

	_, err = os.Lstat(lowerPath)
	if err == nil {
		return false, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	return false, fmt.Errorf("probe case sensitivity at %q: %w", lowerPath, err)
}

// DefaultAndValidateLCTN chooses the default lower_case_table_names value for
// the host OS and probed filesystem case-sensitivity, or validates an explicit
// user-requested value. Incompatible requests return ExitRefusal (3); out-of-range
// values return ExitUsage (2).
func DefaultAndValidateLCTN(requested *int, fsCaseSensitive bool) (int, error) {
	return defaultAndValidateLCTNForOS(requested, fsCaseSensitive, runtime.GOOS)
}

func defaultAndValidateLCTNForOS(requested *int, fsCaseSensitive bool, goos string) (int, error) {
	if requested != nil && (*requested < 0 || *requested > 2) {
		return 0, NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid lower_case_table_names=%d: must be 0, 1, or 2", *requested),
			"omit --lower-case-table-names to use the host filesystem default, or pass 0, 1, or 2",
			nil,
		)
	}

	if goos == "windows" {
		if requested == nil {
			return 1, nil
		}
		if *requested == 0 {
			return 0, NewExitErrorWithHint(
				ExitRefusal,
				"lower_case_table_names=0 is forbidden on Windows",
				"use lower_case_table_names=1 (default) or 2",
				nil,
			)
		}
		return *requested, nil
	}

	if fsCaseSensitive {
		if requested == nil {
			return 0, nil
		}
		if *requested == 2 {
			return 0, NewExitErrorWithHint(
				ExitRefusal,
				"lower_case_table_names=2 is incompatible with a case-sensitive filesystem",
				"use lower_case_table_names=0 (default) or 1",
				nil,
			)
		}
		return *requested, nil
	}

	if goos == "darwin" {
		if requested == nil {
			return 2, nil
		}
		if *requested == 0 {
			return 0, NewExitErrorWithHint(
				ExitRefusal,
				"lower_case_table_names=0 is forbidden on a case-insensitive macOS filesystem",
				"use lower_case_table_names=2 (default) or 1",
				nil,
			)
		}
		return *requested, nil
	}

	// Non-Windows, non-macOS case-insensitive mount (e.g., WSL/DrvFS or SMB on Linux).
	if requested == nil {
		return 1, nil
	}
	if *requested == 0 {
		return 0, NewExitErrorWithHint(
			ExitRefusal,
			"lower_case_table_names=0 is forbidden on a case-insensitive filesystem",
			"use lower_case_table_names=1 (default) or 2",
			nil,
		)
	}
	return *requested, nil
}

// CheckWindowsPathLength returns a warning if the instance's datadir path
// exceeds 100 bytes on Windows, where MySQL's 5-byte @xxxx filename encoding
// can cause RENAME TABLE failures near MAX_PATH.
func CheckWindowsPathLength(instDir string) string {
	return checkWindowsPathLengthForOS(instDir, runtime.GOOS)
}

func checkWindowsPathLengthForOS(instDir, goos string) string {
	if goos != "windows" {
		return ""
	}
	dataDir := filepath.Join(instDir, "data")
	if len(dataDir) <= maxWinDataDirWarnLen {
		return ""
	}
	return fmt.Sprintf(
		"Windows datadir path %q is %d bytes (> %d); deep paths may break 64-character MySQL table renames — consider setting DBBOX_HOME=C:\\dbbox (or PRODMASK_SANDBOX_HOME=C:\\pms)",
		dataDir, len(dataDir), maxWinDataDirWarnLen,
	)
}
