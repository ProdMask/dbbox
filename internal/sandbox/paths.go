package sandbox

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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
// Options, environment variables (DBBOX_HOME and DBBOX_CACHE), and platform
// defaults. All three are absolute, and a leading "~" stands for the home
// directory.
func ResolveLayout(opts Options) (Layout, error) {
	layout, err := resolveLayout(opts, runtime.GOOS, os.Getenv, os.UserHomeDir, os.Geteuid())
	if err != nil {
		return Layout{}, err
	}
	for _, dir := range []*string{&layout.CacheDir, &layout.StateDir, &layout.RuntimeDir} {
		if *dir, err = filepath.Abs(*dir); err != nil {
			return Layout{}, fmt.Errorf("make directory path absolute: %w", err)
		}
	}
	return layout, nil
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

	unifiedHome := firstNonEmpty(getenv("DBBOX_HOME"))
	cacheOverride := firstNonEmpty(getenv("DBBOX_CACHE"))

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
		if xdgRuntime := getenv("XDG_RUNTIME_DIR"); xdgRuntime != "" && isOwnDir(xdgRuntime, euid) {
			layout.RuntimeDir = filepath.Join(xdgRuntime, "dbbox")
		} else {
			layout.RuntimeDir = fmt.Sprintf("/tmp/dbbox-%d", euid)
		}
	}

	for _, dir := range []*string{&layout.CacheDir, &layout.StateDir, &layout.RuntimeDir} {
		*dir = filepath.Clean(*dir)
		rest, tilde := strings.CutPrefix(*dir, "~")
		if !tilde || (rest != "" && !os.IsPathSeparator(rest[0])) {
			continue
		}
		home, err := getHome()
		if err != nil {
			return Layout{}, fmt.Errorf("resolve home directory for %q: %w", *dir, err)
		}
		*dir = filepath.Join(home, rest)
	}
	return layout, nil
}

// isOwnDir reports whether dir is a folder of the user euid. XDG_RUNTIME_DIR can name
// one that is gone after a logout, or that of another user after "sudo" or "su".
func isOwnDir(dir string, euid int) bool {
	fi, err := os.Stat(dir)
	return err == nil && fi.IsDir() && isOwner(fi, euid)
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

// NameLockPath returns the lockfile path of a sandbox name. "up" holds it while it
// creates the sandbox. Names that differ only in upper and lower case share it,
// because not every file system tells them apart. The file is never deleted.
func (l Layout) NameLockPath(name string) string {
	return filepath.Join(l.StateDir, "locks", "name-"+strings.ToLower(name)+".lock")
}

// InstanceLockPath returns the Tier 2 lockfile path for an instance. It is
// outside the instance folder, so the folder can be created, renamed and
// deleted under the lock. The file itself is never deleted.
func (l Layout) InstanceLockPath(id string) string {
	return filepath.Join(l.StateDir, "locks", id+".lock")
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
// <RuntimeDir>/s/<id>-<hash>.sock on Unix platforms (or "" on Windows). It enforces
// len(path) < 100 to avoid the macOS 104-byte AF_UNIX sun_path limit, falling
// back to /tmp/dbbox-<uid>/s/<id>-<hash>.sock with both base and s/ directories
// verified via EnsureOwnerOnlyDir and VerifyNoSymlinkDir. Commands use the path in
// runtime.json: the runtime folder can change while the server runs.
func (l Layout) SocketPath(id string) (string, error) {
	return l.unixSocketPath("s", id)
}

// ControlSocketPath returns the Unix domain socket path for supervisor IPC
// under <RuntimeDir>/c/<id>-<hash>.sock on Unix platforms (or "" on Windows),
// enforcing the same <100-byte AF_UNIX limit and non-symlink directory checks
// with fallback to /tmp/dbbox-<uid>/c/<id>-<hash>.sock.
func (l Layout) ControlSocketPath(id string) (string, error) {
	return l.unixSocketPath("c", id)
}

// socketName returns the name of the socket files of an instance, without ".sock". It
// has a hash of the state folder, because all state folders share one runtime folder
// and a copied state folder has the same IDs.
func (l Layout) socketName(id string) string {
	sum := l.stateHash()
	return id + "-" + hex.EncodeToString(sum[:4])
}

func (l Layout) stateHash() [sha256.Size]byte {
	state, err := filepath.Abs(l.StateDir)
	if err != nil {
		state = filepath.Clean(l.StateDir)
	}
	return sha256.Sum256([]byte(state))
}

// PortOffset returns the place in a range of size ports where the search for a free one
// begins. Each state folder has a place of its own. Otherwise all of them would want the
// lowest free port, and a sandbox would lose its port to another folder while it is
// stopped.
func (l Layout) PortOffset(size int) int {
	sum := l.stateHash()
	return int(binary.BigEndian.Uint32(sum[:4]) % uint32(size))
}

// SocketFiles returns the places where a killed server can have left the socket files
// of an instance: those that its next start would use, and the stored ones unless they
// belong to another state folder.
func (l Layout) SocketFiles(id string, stored ...string) []string {
	if runtime.GOOS == "windows" {
		return nil
	}
	var files []string
	for _, subdir := range []string{"s", "c"} {
		if _, _, path, err := selectUnixSocketPath(l.RuntimeDir, subdir, l.socketName(id), os.Geteuid()); err == nil {
			files = append(files, path)
		}
	}
	for _, path := range stored {
		if filepath.Base(path) == l.socketName(id)+".sock" {
			files = append(files, path)
		}
	}
	return files
}

// ExistingSocket returns path, or "" when no file is there. A logout deletes the
// runtime folder and macOS cleans up $TMPDIR, but the server runs on and answers on
// its TCP port.
func ExistingSocket(path string) string {
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}

func (l Layout) unixSocketPath(subdir, id string) (string, error) {
	if runtime.GOOS == "windows" {
		return "", nil
	}
	baseDir, sockDir, sockPath, err := selectUnixSocketPath(l.RuntimeDir, subdir, l.socketName(id), os.Geteuid())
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

func selectUnixSocketPath(runtimeDir, subdir, name string, euid int) (baseDir, sockDir, sockPath string, err error) {
	if runtimeDir != "" {
		candDir := filepath.Join(runtimeDir, subdir)
		candSock := filepath.Join(candDir, name+".sock")
		if len(candSock) <= maxUnixSocketPathLen {
			return runtimeDir, candDir, candSock, nil
		}
	}
	fbBase := fmt.Sprintf("/tmp/dbbox-%d", euid)
	fbDir := filepath.Join(fbBase, subdir)
	fbSock := filepath.Join(fbDir, name+".sock")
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
		"Windows datadir path %q is %d bytes (> %d); deep paths may break 64-character MySQL table renames — consider setting DBBOX_HOME=C:\\dbbox",
		dataDir, len(dataDir), maxWinDataDirWarnLen,
	)
}
