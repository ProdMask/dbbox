// Package manager implements the top-level local database sandbox lifecycle
// orchestrator, connecting engine binary resolution, golden datadir templates,
// process supervision, copy-on-write snapshots, and hardened dump loading.
package manager

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
	"github.com/ProdMask/dbbox/internal/sandbox/supervisor"
)

const (
	defaultReadyPollInterval = 100 * time.Millisecond
	maxReadyAttemptTimeout   = 2 * time.Second
	shutdownConnectTimeout   = 5 * time.Second
)

// Compile-time check that EngineDaemonHooks satisfies supervisor.DaemonHooks.
var _ supervisor.DaemonHooks = (*EngineDaemonHooks)(nil)

// EngineDaemonHooks adapts engine.Driver, engine.Manager, and
// go-sql-driver/mysql to supervisor.DaemonHooks.
type EngineDaemonHooks struct {
	Layout        sandbox.Layout
	EngineManager *engine.Manager

	// Optional overrides for deterministic unit testing.
	DriverForFn  func(family string) (engine.Driver, error)
	OpenSQLFn    func(driverName, dsn string) (*sql.DB, error)
	PollInterval time.Duration
}

// ExpectedExeNames returns the expected server executable basenames for
// engineFamily so process-ownership verification can validate daemon identity.
func (h *EngineDaemonHooks) ExpectedExeNames(engineFamily string) []string {
	driver, err := h.driverFor(engineFamily)
	if err != nil {
		return nil
	}
	return driver.ExpectedExeNames()
}

// BuildStartArgs resolves the engine basedir, prepares the empty secure-file-priv
// directory, and delegates server argument construction to the engine driver.
func (h *EngineDaemonHooks) BuildStartArgs(inst sandbox.Instance, portNum int, socketPath, initSQLPath string) (string, []string, error) {
	driver, err := h.driverFor(inst.Engine)
	if err != nil {
		return "", nil, err
	}

	baseDir, err := h.resolveBaseDir(inst)
	if err != nil {
		return "", nil, err
	}

	emptyDir := h.Layout.EmptyDir(inst.ID)
	if err := ensureReadOnlyEmptyDir(emptyDir); err != nil {
		return "", nil, sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("prepare empty directory %q", emptyDir), err)
	}

	// A client that was killed leaves its option file with the password behind. No
	// client can be running before the server.
	tmpDir := h.Layout.TmpDir(inst.ID)
	left, _ := os.ReadDir(tmpDir)
	for _, e := range left {
		name := e.Name()
		if strings.HasSuffix(name, ".cnf") && (strings.HasPrefix(name, "load-") || strings.HasPrefix(name, "sql-")) {
			_ = sandbox.RemoveWithRetry(filepath.Join(tmpDir, name))
		}
	}

	cfg := engine.StartConfig{
		BaseDir:      baseDir,
		Inst:         inst,
		DataDir:      h.Layout.DataDir(inst.ID),
		TmpDir:       tmpDir,
		EmptyDir:     emptyDir,
		ErrorLogPath: h.Layout.ErrorLogPath(inst.ID),
		Port:         portNum,
		SocketPath:   socketPath,
		InitSQLPath:  initSQLPath,
		UID:          nil, // Defaults to driver's effectiveUID().
	}
	return driver.BuildStartArgs(cfg)
}

// GenerateBootstrapSQL generates first-boot SQL hardening accounts, roles,
// ownership metadata, and the initial application database.
func (h *EngineDaemonHooks) GenerateBootstrapSQL(inst sandbox.Instance, creds sandbox.Credentials) (string, error) {
	driver, err := h.driverFor(inst.Engine)
	if err != nil {
		return "", err
	}
	return driver.GenerateBootstrapSQL(inst, creds)
}

// GeneratePerBootInitSQL generates restart SQL reconciling roles and ownership
// metadata without recreating the application database.
func (h *EngineDaemonHooks) GeneratePerBootInitSQL(inst sandbox.Instance, creds sandbox.Credentials) (string, error) {
	driver, err := h.driverFor(inst.Engine)
	if err != nil {
		return "", err
	}
	return driver.GeneratePerBootInitSQL(inst, creds)
}

// WaitAndVerifyReady polls the database over AdminDSN until ctx expires,
// confirming connectivity via PingContext and executing Factor 4 ownership
// verification (@@datadir and _dbbox.meta.owner_id).
func (h *EngineDaemonHooks) WaitAndVerifyReady(ctx context.Context, inst sandbox.Instance, portNum int, socketPath string, creds sandbox.Credentials) error {
	if ctx == nil {
		ctx = context.Background()
	}
	driver, err := h.driverFor(inst.Engine)
	if err != nil {
		return err
	}

	expectedOwnerID := strings.TrimSpace(inst.OwnerID)
	if expectedOwnerID == "" {
		ownerFromDisk, rerr := sandbox.ReadOwnerID(h.Layout.OwnerIDPath(inst.ID))
		if rerr != nil {
			return sandbox.NewExitError(sandbox.ExitRefusal, "read sandbox owner.id for ownership verification", rerr)
		}
		expectedOwnerID = ownerFromDisk
	}

	dsn := driver.AdminDSN("127.0.0.1", portNum, socketPath, creds)
	expectedDataDir := h.Layout.DataDir(inst.ID)

	pollInterval := h.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultReadyPollInterval
	}

	var lastErr error
	for {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return lastErr
			}
			return err
		}

		attemptErr, fatal := h.probeReadyOnce(ctx, driver, dsn, expectedDataDir, expectedOwnerID)
		if attemptErr == nil {
			return nil
		}
		if fatal {
			return attemptErr
		}
		lastErr = attemptErr

		timer := time.NewTimer(pollInterval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			if lastErr != nil {
				return lastErr
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (h *EngineDaemonHooks) probeReadyOnce(
	ctx context.Context,
	driver engine.Driver,
	dsn string,
	expectedDataDir string,
	expectedOwnerID string,
) (err error, fatal bool) {
	db, openErr := h.openSQL("mysql", dsn)
	if openErr != nil {
		return openErr, false
	}
	defer func() { _ = db.Close() }()

	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	attemptCtx, cancel := context.WithTimeout(ctx, maxReadyAttemptTimeout)
	defer cancel()

	if err := db.PingContext(attemptCtx); err != nil {
		return err, false
	}

	if err := driver.VerifyOwnership(attemptCtx, db, expectedDataDir, expectedOwnerID); err != nil {
		// Definite ownership mismatch against a live server fails immediately
		// rather than spinning until context timeout.
		if isDefiniteOwnershipMismatch(err) {
			return err, true
		}
		return err, false
	}
	return nil, false
}

// QueryIdleStatus queries Threads_connected and Questions global status
// counters via AdminDSN for supervisor --idle-ttl tracking.
func (h *EngineDaemonHooks) QueryIdleStatus(ctx context.Context, inst sandbox.Instance, portNum int, socketPath string, creds sandbox.Credentials) (int64, int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	driver, err := h.driverFor(inst.Engine)
	if err != nil {
		return 0, 0, err
	}

	dsn := driver.AdminDSN("127.0.0.1", portNum, sandbox.ExistingSocket(socketPath), creds)
	db, err := h.openSQL("mysql", dsn)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = db.Close() }()

	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	const query = "SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected', 'Questions')"
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return 0, 0, fmt.Errorf("query global status: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var (
		threads       int64
		questions     int64
		seenThreads   bool
		seenQuestions bool
	)
	for rows.Next() {
		var name, rawVal string
		if err := rows.Scan(&name, &rawVal); err != nil {
			return 0, 0, fmt.Errorf("scan global status row: %w", err)
		}
		parsed, err := strconv.ParseInt(strings.TrimSpace(rawVal), 10, 64)
		if err != nil {
			return 0, 0, fmt.Errorf("parse status %q=%q: %w", name, rawVal, err)
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "threads_connected":
			threads = parsed
			seenThreads = true
		case "questions":
			questions = parsed
			seenQuestions = true
		}
	}
	if err := rows.Err(); err != nil {
		return 0, 0, fmt.Errorf("iterate global status rows: %w", err)
	}
	if !seenThreads || !seenQuestions {
		return 0, 0, fmt.Errorf("incomplete global status response (threads_connected=%v, questions=%v)", seenThreads, seenQuestions)
	}
	return threads, questions, nil
}

// QuiesceAndShutdown connects via AdminDSN and delegates clean InnoDB quiesce
// and SQL SHUTDOWN to the engine driver. When the socket does not work it uses the
// TCP port.
func (h *EngineDaemonHooks) QuiesceAndShutdown(ctx context.Context, inst sandbox.Instance, portNum int, socketPath string, creds sandbox.Credentials, fast bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	driver, err := h.driverFor(inst.Engine)
	if err != nil {
		return err
	}

	socketPath = sandbox.ExistingSocket(socketPath)
	err = h.shutdownVia(ctx, driver, driver.AdminDSN("127.0.0.1", portNum, socketPath, creds), fast)
	if err != nil && ctx.Err() == nil && socketPath != "" {
		if tcpErr := h.shutdownVia(ctx, driver, driver.AdminDSN("127.0.0.1", portNum, "", creds), fast); tcpErr != nil {
			return fmt.Errorf("%w; on TCP port %d: %w", err, portNum, tcpErr)
		}
		return nil
	}
	return err
}

func (h *EngineDaemonHooks) shutdownVia(ctx context.Context, driver engine.Driver, dsn string, fast bool) error {
	db, err := h.openSQL("mysql", dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	pingCtx, cancel := context.WithTimeout(ctx, shutdownConnectTimeout)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return err
	}
	return driver.QuiesceAndShutdown(ctx, db, fast)
}

// ClassifyStartupError delegates startup error-log diagnostics to the engine driver.
func (h *EngineDaemonHooks) ClassifyStartupError(engineFamily string, exitCode int, errorLogTail string) *sandbox.DiagnosedError {
	driver, err := h.driverFor(engineFamily)
	if err != nil {
		return &sandbox.DiagnosedError{
			Retryable:   false,
			Summary:     fmt.Sprintf("database server exited with status %d", exitCode),
			Remediation: "inspect the server error log for full startup diagnostics",
		}
	}
	return driver.ClassifyStartupError(exitCode, errorLogTail)
}

func (h *EngineDaemonHooks) driverFor(family string) (engine.Driver, error) {
	if h != nil && h.DriverForFn != nil {
		return h.DriverForFn(family)
	}
	return engine.DriverFor(family)
}

func (h *EngineDaemonHooks) openSQL(driverName, dsn string) (*sql.DB, error) {
	if h != nil && h.OpenSQLFn != nil {
		return h.OpenSQLFn(driverName, dsn)
	}
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		return nil, err
	}
	// The driver logs broken connections to stderr by default. Readiness and
	// shutdown checks break connections all the time.
	cfg.Logger = &mysql.NopLogger{}
	conn, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(conn), nil
}

func (h *EngineDaemonHooks) resolveBaseDir(inst sandbox.Instance) (string, error) {
	if dir := strings.TrimSpace(inst.EngineDir); dir != "" {
		return dir, nil
	}

	goos := runtime.GOOS
	goarch := runtime.GOARCH
	if h.EngineManager != nil {
		if strings.TrimSpace(h.EngineManager.GOOS) != "" {
			goos = strings.ToLower(strings.TrimSpace(h.EngineManager.GOOS))
		}
		if strings.TrimSpace(h.EngineManager.GOARCH) != "" {
			goarch = strings.ToLower(strings.TrimSpace(h.EngineManager.GOARCH))
		}
	}

	// Fast path: check exact verified cached engine directory under <cache>/engines/<key>.
	if inst.Engine != "" && inst.Version != "" {
		cacheKey := engine.EngineCacheKey(inst.Engine, inst.Version, goos, goarch)
		cachedDir := filepath.Join(h.Layout.EnginesDir(), cacheKey)
		if fi, err := os.Stat(filepath.Join(cachedDir, ".verified")); err == nil && fi.Mode().IsRegular() {
			return cachedDir, nil
		}
	}

	// Offline lookup across local cache and system/Homebrew installations without
	// consulting ambient DBBOX_ENGINE_DIR overrides
	// so environment variables cannot hijack an already-created sandbox.
	var em *engine.Manager
	if h.EngineManager != nil {
		cp := *h.EngineManager
		cp.Offline = true
		em = &cp
	} else {
		em = &engine.Manager{Layout: h.Layout, Offline: true}
	}
	if baseDir, ok := findVerifiedCachedBaseDir(em, inst.Engine, inst.Version, goos, goarch); ok {
		return baseDir, nil
	}

	driver, err := h.driverFor(inst.Engine)
	if err != nil {
		return "", err
	}
	if sysDir, ok := driver.DetectSystemInstall(sandbox.EngineSpec{
		Family:  inst.Engine,
		Version: inst.Version,
	}); ok {
		return sysDir, nil
	}

	return "", sandbox.NewExitErrorWithHint(
		sandbox.ExitRuntime,
		fmt.Sprintf("the server of sandbox %q, %s %s, is not on this computer any more, and no later %s.x either", inst.Name, inst.Engine, inst.Version, sandbox.VersionSeries(inst.Version)),
		em.HowToInstall(sandbox.EngineSpec{Family: inst.Engine, Version: inst.Version}),
		nil,
	).Because(sandbox.ReasonEngineNotFound)
}

// engineLocation returns the engine folder of a sandbox and where it comes from:
// "downloaded" (the engine cache), "system" or "given" (--engine-dir).
func (m *Manager) engineLocation(inst sandbox.Instance) (dir, source string) {
	if m.Hooks == nil {
		return "", ""
	}
	dir, err := m.Hooks.resolveBaseDir(inst)
	switch {
	case err != nil:
		return "", ""
	case strings.TrimSpace(inst.EngineDir) != "":
		return dir, "given"
	case filepath.Dir(dir) == filepath.Clean(m.Layout.EnginesDir()):
		return dir, "downloaded"
	}
	return dir, "system"
}

// repairEngine installs the cached engine of an existing sandbox again when
// files of it are missing.
func (m *Manager) repairEngine(ctx context.Context, inst sandbox.Instance, opts UpOptions) error {
	concrete, ok := m.EngineManager.(*engine.Manager)
	if !ok || concrete == nil || inst.EngineDir != "" || strings.TrimSpace(opts.EngineDir) != "" {
		return nil
	}
	em := *concrete
	em.Offline = em.Offline || opts.Offline
	return em.RepairCached(ctx, sandbox.EngineSpec{Family: inst.Engine, Version: inst.Version})
}

func findVerifiedCachedBaseDir(em EngineManager, family, version, goos, goarch string) (string, bool) {
	if em == nil || family == "" {
		return "", false
	}
	items, err := em.ListInstalled()
	if err != nil {
		return "", false
	}
	var bestDir string
	for _, item := range items {
		if !item.Verified {
			continue
		}
		if item.Family != family || item.OS != goos || item.Arch != goarch {
			continue
		}
		if !engineVersionCompatible(item.Version, version) {
			continue
		}
		if item.Version == version {
			return item.BaseDir, true
		}
		if bestDir == "" {
			bestDir = item.BaseDir
		}
	}
	return bestDir, bestDir != ""
}

func ensureReadOnlyEmptyDir(dir string) error {
	if err := sandbox.EnsureOwnerOnlyDir(dir); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o500); err != nil {
			return fmt.Errorf("chmod 0500 %q: %w", dir, err)
		}
	}
	return nil
}

func isDefiniteOwnershipMismatch(err error) bool {
	if err == nil {
		return false
	}
	var ee *sandbox.ExitError
	if !errors.As(err, &ee) || ee.Code != sandbox.ExitRefusal {
		return false
	}
	lower := strings.ToLower(ee.Msg)
	return strings.Contains(lower, "does not match expected") ||
		strings.Contains(lower, "owner_id mismatch") ||
		strings.Contains(lower, "expected owner_id is empty") ||
		strings.Contains(lower, "expected datadir is empty")
}
