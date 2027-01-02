package manager

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/internal/proctest"
	"github.com/ProdMask/dbbox/internal/sandbox/snapshot"
	"github.com/ProdMask/dbbox/internal/sandbox/supervisor"
)

const fakeClientHelperEnv = "DBBOX_MANAGER_TEST_FAKE_CLIENT"

func TestMain(m *testing.M) {
	engine.SearchInstalled = false
	proctest.Main()
	serverVersionMain()
	embedderMain()
	if mode := os.Getenv(fakeClientHelperEnv); mode != "" {
		os.Exit(runFakeClientHelper(mode))
	}
	os.Exit(m.Run())
}

// runFakeClientHelper acts as a fake mysql/mariadb client binary for testing
// the real loader.Loader + loader.SanitizeStream pipeline without a live server.
func runFakeClientHelper(mode string) int {
	switch mode {
	case "ok":
		_, _ = io.Copy(io.Discard, os.Stdin)
		return 0
	case "sql-error":
		_, _ = io.Copy(io.Discard, os.Stdin)
		fmt.Fprintln(os.Stderr, "ERROR 1064 (42000) at line 3: You have an error in your SQL syntax near 'SSN-123-45-6789' at line 3")
		return 1
	default:
		fmt.Fprintf(os.Stderr, "unknown fake client mode %q\n", mode)
		return 2
	}
}

// --- In-memory fake database/sql driver for EngineDaemonHooks tests ---

var (
	fakeSQLMu      sync.Mutex
	fakeSQLStates  = map[string]*fakeSQLServer{}
	fakeSQLSeq     atomic.Int64
	fakeSQLRegOnce sync.Once
	fakeSQLDrvName = "dbbox_manager_fakesql"
)

type fakeSQLServer struct {
	mu            sync.Mutex
	failPingsLeft int
	dataDir       string
	ownerID       string
	threads       string
	questions     string
	reverseStatus bool
	execLog       []string
}

func registerFakeSQLDriver(srv *fakeSQLServer) (string, func()) {
	fakeSQLRegOnce.Do(func() {
		sql.Register(fakeSQLDrvName, fakeSQLDriver{})
	})
	id := fmt.Sprintf("srv-%d", fakeSQLSeq.Add(1))
	fakeSQLMu.Lock()
	fakeSQLStates[id] = srv
	fakeSQLMu.Unlock()
	return id, func() {
		fakeSQLMu.Lock()
		delete(fakeSQLStates, id)
		fakeSQLMu.Unlock()
	}
}

type fakeSQLDriver struct{}

func (fakeSQLDriver) Open(name string) (driver.Conn, error) {
	fakeSQLMu.Lock()
	srv, ok := fakeSQLStates[name]
	fakeSQLMu.Unlock()
	if !ok {
		return nil, fmt.Errorf("unknown fake sql server %q", name)
	}
	return &fakeSQLConn{srv: srv}, nil
}

type fakeSQLConn struct {
	srv *fakeSQLServer
}

func (c *fakeSQLConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not implemented") }
func (c *fakeSQLConn) Close() error                        { return nil }
func (c *fakeSQLConn) Begin() (driver.Tx, error)           { return nil, errors.New("not implemented") }

func (c *fakeSQLConn) Ping(context.Context) error {
	c.srv.mu.Lock()
	defer c.srv.mu.Unlock()
	if c.srv.failPingsLeft > 0 {
		c.srv.failPingsLeft--
		return errors.New("connection refused (starting up)")
	}
	return nil
}

func (c *fakeSQLConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.srv.mu.Lock()
	defer c.srv.mu.Unlock()
	q := strings.ToLower(strings.TrimSpace(query))
	switch {
	case strings.Contains(q, "select @@datadir"):
		return &fakeSQLRows{
			cols: []string{"@@datadir"},
			rows: [][]driver.Value{{c.srv.dataDir}},
		}, nil
	case strings.Contains(q, "from _dbbox.meta"):
		return &fakeSQLRows{
			cols: []string{"owner_id"},
			rows: [][]driver.Value{{c.srv.ownerID}},
		}, nil
	case strings.Contains(q, "show global status"):
		rows := [][]driver.Value{
			{"Threads_connected", c.srv.threads},
			{"Questions", c.srv.questions},
		}
		if c.srv.reverseStatus {
			rows[0], rows[1] = rows[1], rows[0]
		}
		return &fakeSQLRows{
			cols: []string{"Variable_name", "Value"},
			rows: rows,
		}, nil
	default:
		return nil, fmt.Errorf("unexpected query %q", query)
	}
}

func (c *fakeSQLConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.srv.mu.Lock()
	defer c.srv.mu.Unlock()
	c.srv.execLog = append(c.srv.execLog, strings.TrimSpace(query))
	if strings.EqualFold(strings.TrimSpace(query), "SHUTDOWN") {
		return nil, io.EOF // Simulate real server closing socket during SHUTDOWN.
	}
	return driver.RowsAffected(0), nil
}

type fakeSQLRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *fakeSQLRows) Columns() []string { return r.cols }
func (r *fakeSQLRows) Close() error      { return nil }
func (r *fakeSQLRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

// --- Fake sub-managers for deterministic Manager orchestration tests ---

type fakeEngineMgr struct {
	mu             sync.Mutex
	resolveCalls   int
	installCalls   int
	listCalls      int
	verifyCalls    int
	removeCalls    int
	baseDir        string
	clientBin      string
	resolveErr     error
	installedItems []engine.InstalledEngine
}

func (f *fakeEngineMgr) Resolve(_ context.Context, spec sandbox.EngineSpec, engineDirOverride string) (engine.ResolvedEngine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resolveCalls++
	if f.resolveErr != nil {
		return engine.ResolvedEngine{}, f.resolveErr
	}
	ver := spec.Version
	if len(strings.Split(ver, ".")) == 2 {
		ver += ".13"
	}
	bd := f.baseDir
	source := "cache"
	if engineDirOverride != "" {
		bd = engineDirOverride
		source = "override"
	}
	return engine.ResolvedEngine{
		Spec:      sandbox.EngineSpec{Family: spec.Family, Version: ver},
		BaseDir:   bd,
		ServerBin: filepath.Join(bd, "bin", "mysqld"),
		ClientBin: f.clientBin,
		Source:    source,
	}, nil
}

func (f *fakeEngineMgr) Install(_ context.Context, spec sandbox.EngineSpec) (engine.ResolvedEngine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.installCalls++
	return engine.ResolvedEngine{Spec: spec, BaseDir: f.baseDir, Source: "downloaded"}, nil
}

func (f *fakeEngineMgr) ListInstalled() ([]engine.InstalledEngine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listCalls++
	return append([]engine.InstalledEngine(nil), f.installedItems...), nil
}

func (f *fakeEngineMgr) VerifyCached(context.Context) ([]engine.InstalledEngine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.verifyCalls++
	return append([]engine.InstalledEngine(nil), f.installedItems...), nil
}

func (f *fakeEngineMgr) RemoveCached(context.Context, sandbox.EngineSpec, bool) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removeCalls++
	return nil, nil
}

type fakeSupervisor struct {
	mu             sync.Mutex
	layout         sandbox.Layout
	nextPort       int
	startCalls     int
	ephemeralCalls int
	stopCalls      int
	stopOpts       []supervisor.StopOpts
	releasedPorts  []int
	supLoopCalls   int
	watchLoopCalls int
	states         map[string]sandbox.RuntimeState
	startErr       error
	beforeStart    func(sandbox.Instance) error
	stopErr        error
	assertUnlocked bool
	portFallback   string
	socket         string
}

func newFakeSupervisor(layout sandbox.Layout) *fakeSupervisor {
	return &fakeSupervisor{
		layout:         layout,
		nextPort:       23100,
		states:         make(map[string]sandbox.RuntimeState),
		assertUnlocked: true,
	}
}

func (f *fakeSupervisor) StartDetached(_ context.Context, inst sandbox.Instance, preferredPort int) (sandbox.RuntimeState, error) {
	if f.assertUnlocked {
		// Prove caller released Tier 2 instance.lock BEFORE StartDetached!
		lock, ok, err := flock.TryAcquire(f.layout.InstanceLockPath(inst.ID))
		if err != nil {
			return sandbox.RuntimeState{}, fmt.Errorf("test lock check failed: %w", err)
		}
		if !ok {
			return sandbox.RuntimeState{}, errors.New("DEADLOCK VIOLATION: StartDetached called while instance.lock is still held")
		}
		_ = lock.Release()
	}
	if f.beforeStart != nil {
		if err := f.beforeStart(inst); err != nil {
			return sandbox.RuntimeState{}, err
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.startCalls++
	if f.startErr != nil {
		return sandbox.RuntimeState{}, f.startErr
	}

	p := preferredPort
	if p <= 0 {
		p = f.nextPort
		f.nextPort++
	}
	rt := sandbox.RuntimeState{
		SchemaVersion:       sandbox.StateSchemaVersion,
		State:               sandbox.StateRunning,
		Host:                "127.0.0.1",
		Port:                p,
		DBPID:               os.Getpid(),
		DBStartID:           "1",
		SupervisorPID:       os.Getpid(),
		SupervisorStartID:   "1",
		DataDir:             f.layout.DataDir(inst.ID),
		Settings:            sandbox.SettingsOf(inst),
		Socket:              f.socket,
		StartedAt:           time.Now().UTC(),
		PortFallbackWarning: f.portFallback,
	}
	f.states[inst.ID] = rt
	_ = sandbox.WriteRuntimeState(f.layout.RuntimeJSONPath(inst.ID), rt)
	_ = sandbox.WritePortsRegistry(f.layout.PortsPath(), sandbox.PortsRegistry{
		Ports: map[int]sandbox.PortReservation{p: {Port: p, InstanceID: inst.ID}},
	})

	// Mimic supervisor updating Bootstrapped & LastPort in instance.json.
	if onDisk, err := sandbox.ReadInstance(f.layout.InstanceJSONPath(inst.ID)); err == nil {
		onDisk.Bootstrapped = true
		onDisk.LastPort = p
		_ = sandbox.WriteInstance(f.layout.InstanceJSONPath(inst.ID), onDisk)
	}
	return rt, nil
}

func (f *fakeSupervisor) RunEphemeral(_ context.Context, inst sandbox.Instance, onReady func(sandbox.RuntimeState) error) error {
	if f.beforeStart != nil {
		if err := f.beforeStart(inst); err != nil {
			return err
		}
	}
	f.mu.Lock()
	f.ephemeralCalls++
	p := inst.PinnedPort
	if p <= 0 {
		p = f.nextPort
		f.nextPort++
	}
	rt := sandbox.RuntimeState{
		SchemaVersion: sandbox.StateSchemaVersion,
		State:         sandbox.StateRunning,
		Host:          "127.0.0.1",
		Port:          p,
		DBPID:         os.Getpid(),
		DataDir:       f.layout.DataDir(inst.ID),
		StartedAt:     time.Now().UTC(),
	}
	f.states[inst.ID] = rt
	f.mu.Unlock()

	_ = sandbox.WriteRuntimeState(f.layout.RuntimeJSONPath(inst.ID), rt)
	if onReady != nil {
		return onReady(rt)
	}
	return nil
}

func (f *fakeSupervisor) Stop(_ context.Context, inst sandbox.Instance, opts supervisor.StopOpts) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCalls++
	f.stopOpts = append(f.stopOpts, opts)
	if f.stopErr != nil {
		return f.stopErr
	}
	rt := f.states[inst.ID]
	rt.SchemaVersion = sandbox.StateSchemaVersion
	rt.State = sandbox.StateStopped
	rt.Host = "127.0.0.1"
	rt.DataDir = f.layout.DataDir(inst.ID)
	rt.StoppedAt = time.Now().UTC()
	rt.StopRequestedAt = nil
	f.states[inst.ID] = rt
	if _, err := os.Stat(f.layout.InstanceDir(inst.ID)); err == nil {
		_ = sandbox.WriteRuntimeState(f.layout.RuntimeJSONPath(inst.ID), rt)
	}
	return nil
}

func (f *fakeSupervisor) Status(_ context.Context, inst sandbox.Instance) (sandbox.RuntimeState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if rt, ok := f.states[inst.ID]; ok {
		return rt, nil
	}
	if rt, err := sandbox.ReadRuntimeState(f.layout.RuntimeJSONPath(inst.ID)); err == nil {
		return rt, nil
	}
	return sandbox.RuntimeState{
		SchemaVersion: sandbox.StateSchemaVersion,
		State:         sandbox.StateStopped,
		Host:          "127.0.0.1",
		Port:          inst.LastPort,
		DataDir:       f.layout.DataDir(inst.ID),
	}, nil
}

func (f *fakeSupervisor) ReleasePort(_ context.Context, portNum int, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.releasedPorts = append(f.releasedPorts, portNum)
	return nil
}

func (f *fakeSupervisor) RunSupervisorLoop(context.Context, string, int) error {
	f.mu.Lock()
	f.supLoopCalls++
	f.mu.Unlock()
	return nil
}

func (f *fakeSupervisor) RunWatchdogLoop(context.Context, string, int) error {
	f.mu.Lock()
	f.watchLoopCalls++
	f.mu.Unlock()
	return nil
}

// --- Test Harness Helper ---

type testHarness struct {
	mgr     *Manager
	eng     *fakeEngineMgr
	sup     *fakeSupervisor
	tplDir  string
	now     time.Time
	rootDir string
	// What the CLI would print on stderr while a command runs.
	progress *shownText
}

// shownText can be read while a command still writes to it.
type shownText struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (s *shownText) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.text.Write(p)
}

func (s *shownText) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.text.String()
}

func (s *shownText) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.text.Reset()
}

// then calls do as soon as text is shown, at the latest after half a minute.
func (s *shownText) then(text string, do func()) {
	go func() {
		defer do()
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end) && !strings.Contains(s.String(), text); {
			time.Sleep(10 * time.Millisecond)
		}
	}()
}

func newTestHarness(t *testing.T, gate sandbox.LoadGate) *testHarness {
	t.Helper()
	root := t.TempDir()
	cacheDir := filepath.Join(root, "cache")
	stateDir := filepath.Join(root, "s")
	runtimeDir := filepath.Join(root, "rt")

	// Prepare a fake engine basedir and golden template datadir.
	fakeBaseDir := filepath.Join(root, "fake-engine")
	if err := os.MkdirAll(filepath.Join(fakeBaseDir, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir fake engine bin: %v", err)
	}
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	tplDir := filepath.Join(root, "golden-tpl-data")
	if err := os.MkdirAll(tplDir, 0o700); err != nil {
		t.Fatalf("mkdir tpl dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tplDir, "ibdata1"), []byte("GOLDEN-IBDATA1-HEADER-BYTES"), 0o600); err != nil {
		t.Fatalf("write fake ibdata1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tplDir, "mysql.ibd"), []byte("GOLDEN-MYSQL-IBD"), 0o600); err != nil {
		t.Fatalf("write fake mysql.ibd: %v", err)
	}

	progress := &shownText{}
	mgr, err := New(sandbox.Options{
		CacheDir:   cacheDir,
		StateDir:   stateDir,
		RuntimeDir: runtimeDir,
		LoadGate:   gate,
		Progress:   progress,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	eng := &fakeEngineMgr{
		baseDir:   fakeBaseDir,
		clientBin: exePath,
	}
	sup := newFakeSupervisor(mgr.Layout)
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	h := &testHarness{
		mgr:     mgr,
		eng:     eng,
		sup:     sup,
		tplDir:  tplDir,
		now:     now,
		rootDir: root,

		progress: progress,
	}

	mgr.EngineManager = eng
	mgr.Supervisor = sup
	mgr.Now = func() time.Time { return h.now }
	mgr.EnsureTemplate = func(_ context.Context, _ sandbox.Layout, _ engine.Driver, _ string, _ sandbox.EngineSpec, _ engine.TemplateConfig) (string, error) {
		return tplDir, nil
	}
	mgr.AvailableRAMMB = func() (int64, error) { return 8192, nil }
	return h
}

func envMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, entry := range env {
		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			m[entry[:idx]] = entry[idx+1:]
		}
	}
	return m
}

// --- 1. EngineDaemonHooks Unit Tests ---

func TestEngineDaemonHooks(t *testing.T) {
	root := t.TempDir()
	layout := sandbox.Layout{
		CacheDir:   filepath.Join(root, "cache"),
		StateDir:   filepath.Join(root, "s"),
		RuntimeDir: filepath.Join(root, "rt"),
	}

	// Create fake MySQL and MariaDB engine directories.
	mysqlBinName := "mysqld"
	mariaBinName := "mariadbd"
	if runtime.GOOS == "windows" {
		mysqlBinName += ".exe"
		mariaBinName += ".exe"
	}
	mysqlBase := filepath.Join(layout.EnginesDir(), engine.EngineCacheKey("mysql", "8.4.13", runtime.GOOS, runtime.GOARCH))
	if err := os.MkdirAll(filepath.Join(mysqlBase, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir mysql cache: %v", err)
	}
	if err := os.WriteFile(filepath.Join(mysqlBase, "bin", mysqlBinName), []byte("bin"), 0o755); err != nil {
		t.Fatalf("write fake mysqld: %v", err)
	}
	if err := os.WriteFile(filepath.Join(mysqlBase, ".verified"), []byte(`{"family":"mysql","version":"8.4.13"}`), 0o644); err != nil {
		t.Fatalf("write .verified: %v", err)
	}

	mariaBase := filepath.Join(root, "custom-mariadb")
	if err := os.MkdirAll(filepath.Join(mariaBase, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir mariadb dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(mariaBase, "bin", mariaBinName), []byte("bin"), 0o755); err != nil {
		t.Fatalf("write fake mariadbd: %v", err)
	}

	instID := "abcd1234"
	if err := sandbox.EnsureOwnerOnlyDir(layout.InstanceDir(instID)); err != nil {
		t.Fatalf("EnsureOwnerOnlyDir: %v", err)
	}

	hooks := &EngineDaemonHooks{
		Layout:        layout,
		EngineManager: &engine.Manager{Layout: layout, Offline: true},
		PollInterval:  10 * time.Millisecond,
	}

	// ExpectedExeNames.
	if exes := hooks.ExpectedExeNames("mysql"); len(exes) == 0 || exes[0] != "mysqld" {
		t.Fatalf("unexpected mysql exe names: %v", exes)
	}
	if exes := hooks.ExpectedExeNames("mariadb"); len(exes) == 0 || exes[0] != "mariadbd" {
		t.Fatalf("unexpected mariadb exe names: %v", exes)
	}
	if exes := hooks.ExpectedExeNames("unknown"); exes != nil {
		t.Fatalf("expected nil exe names for unknown engine, got %v", exes)
	}

	// BuildStartArgs for MySQL (resolved from verified cache).
	mysqlInst := sandbox.Instance{
		ID:       instID,
		Name:     "shop",
		Engine:   "mysql",
		Version:  "8.4.13",
		Database: "app",
		LCTN:     1,
		RAM:      "64M",
		Timezone: "+00:00",
		OwnerID:  "0123456789abcdef0123456789abcdef",
	}
	bin, args, err := hooks.BuildStartArgs(mysqlInst, 23105, "", filepath.Join(layout.InstanceDir(instID), "bootstrap.sql"))
	if err != nil {
		t.Fatalf("BuildStartArgs(mysql): %v", err)
	}
	if !strings.HasSuffix(bin, mysqlBinName) {
		t.Fatalf("unexpected mysql bin %q", bin)
	}
	if len(args) == 0 || args[0] != "--no-defaults" {
		t.Fatalf("expected --no-defaults at argv[1], got %v", args)
	}

	// BuildStartArgs for MariaDB (resolved from EngineDir, ensures empty/ dir).
	mariaInst := mysqlInst
	mariaInst.Engine = "mariadb"
	mariaInst.Version = "11.8.2"
	mariaInst.EngineDir = mariaBase
	bin, args, err = hooks.BuildStartArgs(mariaInst, 23106, "", "")
	if err != nil {
		t.Fatalf("BuildStartArgs(mariadb): %v", err)
	}
	if !strings.HasSuffix(bin, mariaBinName) {
		t.Fatalf("unexpected mariadb bin %q", bin)
	}
	foundEmptyFlag := false
	wantEmptyFlag := "--secure-file-priv=" + layout.EmptyDir(instID)
	for _, a := range args {
		if a == wantEmptyFlag {
			foundEmptyFlag = true
		}
	}
	if !foundEmptyFlag {
		t.Fatalf("expected %q in mariadb args %v", wantEmptyFlag, args)
	}
	emptyInfo, err := os.Stat(layout.EmptyDir(instID))
	if err != nil || !emptyInfo.IsDir() {
		t.Fatalf("expected empty dir to exist: %v", err)
	}
	if runtime.GOOS != "windows" && emptyInfo.Mode().Perm() != 0o500 {
		t.Fatalf("expected 0500 mode on Unix empty dir, got %04o", emptyInfo.Mode().Perm())
	}

	// GenerateBootstrapSQL vs GeneratePerBootInitSQL.
	creds, err := sandbox.GenerateCredentials()
	if err != nil {
		t.Fatalf("GenerateCredentials: %v", err)
	}
	bootSQL, err := hooks.GenerateBootstrapSQL(mysqlInst, creds)
	if err != nil {
		t.Fatalf("GenerateBootstrapSQL: %v", err)
	}
	if !strings.Contains(bootSQL, "CREATE DATABASE IF NOT EXISTS `app`") {
		t.Fatalf("bootstrap SQL missing app DB creation: %s", bootSQL)
	}
	initSQL, err := hooks.GeneratePerBootInitSQL(mysqlInst, creds)
	if err != nil {
		t.Fatalf("GeneratePerBootInitSQL: %v", err)
	}
	if strings.Contains(initSQL, "CREATE DATABASE") {
		t.Fatalf("per-boot init SQL must not recreate databases: %s", initSQL)
	}

	// WaitAndVerifyReady: retries transient pings, succeeds when datadir + owner_id match.
	if err := os.MkdirAll(layout.DataDir(instID), 0o700); err != nil {
		t.Fatal(err)
	}
	srv := &fakeSQLServer{
		failPingsLeft: 2,
		dataDir:       layout.DataDir(instID),
		ownerID:       mysqlInst.OwnerID,
		threads:       "1",
		questions:     "42",
		reverseStatus: true,
	}
	srvID, unregister := registerFakeSQLDriver(srv)
	defer unregister()
	hooks.OpenSQLFn = func(_, _ string) (*sql.DB, error) {
		return sql.Open(fakeSQLDrvName, srvID)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := hooks.WaitAndVerifyReady(ctx, mysqlInst, 23105, "", creds); err != nil {
		t.Fatalf("WaitAndVerifyReady failed: %v", err)
	}

	// WaitAndVerifyReady: refuses mismatched owner_id immediately with ExitRefusal (3).
	srv.mu.Lock()
	srv.ownerID = "ffffffffffffffffffffffffffffffff"
	srv.mu.Unlock()
	err = hooks.WaitAndVerifyReady(ctx, mysqlInst, 23105, "", creds)
	if sandbox.ExitCode(err) != sandbox.ExitRefusal {
		t.Fatalf("expected ExitRefusal (3) on owner_id mismatch, got code %d: %v", sandbox.ExitCode(err), err)
	}

	// QueryIdleStatus parses Threads_connected and Questions even in reversed row order.
	threads, questions, err := hooks.QueryIdleStatus(ctx, mysqlInst, 23105, "", creds)
	if err != nil {
		t.Fatalf("QueryIdleStatus: %v", err)
	}
	if threads != 1 || questions != 42 {
		t.Fatalf("QueryIdleStatus got (%d, %d), want (1, 42)", threads, questions)
	}

	// QuiesceAndShutdown: fast=false runs innodb_fast_shutdown=0 then SHUTDOWN.
	if err := hooks.QuiesceAndShutdown(ctx, mysqlInst, 23105, "", creds, false); err != nil {
		t.Fatalf("QuiesceAndShutdown(fast=false): %v", err)
	}
	srv.mu.Lock()
	gotSlow := append([]string(nil), srv.execLog...)
	srv.execLog = nil
	srv.mu.Unlock()
	if len(gotSlow) != 2 || gotSlow[0] != "SET GLOBAL innodb_fast_shutdown = 0" || gotSlow[1] != "SHUTDOWN" {
		t.Fatalf("unexpected slow shutdown SQL sequence: %v", gotSlow)
	}

	// QuiesceAndShutdown: fast=true runs SHUTDOWN directly.
	if err := hooks.QuiesceAndShutdown(ctx, mysqlInst, 23105, "", creds, true); err != nil {
		t.Fatalf("QuiesceAndShutdown(fast=true): %v", err)
	}
	srv.mu.Lock()
	gotFast := append([]string(nil), srv.execLog...)
	srv.mu.Unlock()
	if len(gotFast) != 1 || gotFast[0] != "SHUTDOWN" {
		t.Fatalf("unexpected fast shutdown SQL sequence: %v", gotFast)
	}

	// ClassifyStartupError detects bind conflict.
	diag := hooks.ClassifyStartupError("mysql", 1, "[ERROR] Can't start server: Bind on TCP/IP port: Address already in use")
	if diag == nil || !diag.Retryable || diag.Reason != sandbox.ReasonPortInUse {
		t.Fatalf("expected retryable PORT_CONFLICT, got %+v", diag)
	}
}

// --- 2. Upfront Validation & Flag Conflict Tests ---

func TestUpValidationAndFlagConflicts(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	intPtr := func(v int) *int { return &v }

	cases := []struct {
		name     string
		opts     UpOptions
		wantCode int
		setup    func()
	}{
		{
			name:     "reserved windows name",
			opts:     UpOptions{Name: "CON"},
			wantCode: sandbox.ExitUsage,
		},
		{
			name:     "system db name",
			opts:     UpOptions{Name: "valid", Database: "mysql"},
			wantCode: sandbox.ExitUsage,
		},
		{
			name:     "named timezone rejected",
			opts:     UpOptions{Name: "valid", Timezone: "America/New_York"},
			wantCode: sandbox.ExitUsage,
		},
		{
			name:     "unsupported engine family",
			opts:     UpOptions{Name: "valid", Engine: "postgres@16"},
			wantCode: sandbox.ExitUsage,
		},
		{
			name:     "ram below 16M",
			opts:     UpOptions{Name: "valid", RAM: "4M"},
			wantCode: sandbox.ExitUsage,
		},
		{
			name:     "privileged port",
			opts:     UpOptions{Name: "valid", Port: 80},
			wantCode: sandbox.ExitUsage,
		},
		{
			name:     "ephemeral with ttl",
			opts:     UpOptions{Ephemeral: true, TTL: "5m"},
			wantCode: sandbox.ExitUsage,
		},
		{
			name:     "ephemeral with idle-ttl",
			opts:     UpOptions{Ephemeral: true, IdleTTL: "5m"},
			wantCode: sandbox.ExitUsage,
		},
		{
			name:     "invalid snap-after-load name",
			opts:     UpOptions{Name: "valid", SnapAfterLoad: "NUL"},
			wantCode: sandbox.ExitUsage,
		},
		{
			name:     "out-of-range lctn",
			opts:     UpOptions{Name: "valid", LCTN: intPtr(3)},
			wantCode: sandbox.ExitUsage,
		},
		{
			name:     "incompatible lctn on case-insensitive fs",
			opts:     UpOptions{Name: "valid", LCTN: intPtr(0)},
			wantCode: sandbox.ExitRefusal,
			setup: func() {
				h.mgr.ProbeFSCaseSensitive = func(string) (bool, error) { return false, nil }
			},
		},
		{
			name:     "min-free-ram guardrail exceeded",
			opts:     UpOptions{Name: "valid", MinFreeRAMMB: 16384},
			wantCode: sandbox.ExitRuntime,
			setup: func() {
				h.mgr.ProbeFSCaseSensitive = sandbox.ProbeFSCaseSensitive
				h.mgr.AvailableRAMMB = func() (int64, error) { return 4096, nil }
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.mgr.ProbeFSCaseSensitive = sandbox.ProbeFSCaseSensitive
			h.mgr.AvailableRAMMB = func() (int64, error) { return 8192, nil }
			if tc.setup != nil {
				tc.setup()
			}
			_, err := h.mgr.Up(ctx, tc.opts)
			if err == nil {
				t.Fatalf("expected error with exit code %d, got nil", tc.wantCode)
			}
			if got := sandbox.ExitCode(err); got != tc.wantCode {
				t.Fatalf("got exit code %d, want %d (err: %v)", got, tc.wantCode, err)
			}
		})
	}

	// Verify ZERO disk state created across all rejected calls.
	if _, err := os.Stat(h.mgr.Layout.NamesPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected names.json to remain absent, got err=%v", err)
	}
	if entries, err := os.ReadDir(filepath.Join(h.mgr.Layout.StateDir, "i")); err == nil && len(entries) > 0 {
		t.Fatalf("expected zero instance dirs, found %d", len(entries))
	}
}

// --- 3. Pass 1 LoadGate Refusal Leaves Zero State ---

func TestUpPass1LoadGateRefusalLeavesZeroState(t *testing.T) {
	gateCalled := false
	gate := func(_ context.Context, dumpPath string, _ sandbox.GateOptions) (sandbox.GateResult, error) {
		gateCalled = true
		return sandbox.GateResult{}, sandbox.NewExitError(sandbox.ExitRefusal, "high-severity PII detected in "+filepath.Base(dumpPath), nil)
	}
	h := newTestHarness(t, gate)

	dumpPath := filepath.Join(h.rootDir, "raw-prod.sql")
	if err := os.WriteFile(dumpPath, []byte("SELECT 1;\n"), 0o600); err != nil {
		t.Fatalf("write dump: %v", err)
	}

	_, err := h.mgr.Up(context.Background(), UpOptions{
		Name:     "pii-box",
		FromDump: dumpPath,
	})
	if !gateCalled {
		t.Fatalf("expected LoadGate to be called")
	}
	if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
		t.Fatalf("expected ExitRefusal (3), got %d: %v", got, err)
	}

	// Verify zero engine resolution, zero supervisor boot, zero names.json, zero <inst>.
	if h.eng.resolveCalls != 0 {
		t.Fatalf("expected 0 EngineManager.Resolve calls after Pass 1 refusal, got %d", h.eng.resolveCalls)
	}
	if h.sup.startCalls != 0 {
		t.Fatalf("expected 0 Supervisor.StartDetached calls after Pass 1 refusal, got %d", h.sup.startCalls)
	}
	if _, err := os.Stat(h.mgr.Layout.NamesPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected zero names.json after Pass 1 refusal, stat err=%v", err)
	}
	if entries, err := os.ReadDir(filepath.Join(h.mgr.Layout.StateDir, "i")); err == nil && len(entries) > 0 {
		t.Fatalf("expected zero <inst> directories after Pass 1 refusal, got %d", len(entries))
	}
}

// --- 4. Pass 2 Sanitizer Refusal Auto-Rollback & KeepOnError ---

func TestUpPass2SanitizerRefusalRollbackAndKeepOnError(t *testing.T) {
	t.Setenv(fakeClientHelperEnv, "ok")

	gate := func(_ context.Context, _ string, _ sandbox.GateOptions) (sandbox.GateResult, error) {
		return sandbox.GateResult{Provenance: "checked"}, nil
	}
	h := newTestHarness(t, gate)

	maliciousDump := filepath.Join(h.rootDir, "malicious.sql")
	if err := os.WriteFile(maliciousDump, []byte("SELECT 1 \\! id;\n"), 0o600); err != nil {
		t.Fatalf("write malicious dump: %v", err)
	}

	// Default (KeepOnError: false): Pass 2 sanitizer fails with ExitRefusal (3) and auto-rolls back.
	_, err := h.mgr.Up(context.Background(), UpOptions{
		Name:     "rollback-box",
		FromDump: maliciousDump,
	})
	if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
		t.Fatalf("expected ExitRefusal (3) from Pass 2 sanitizer, got %d: %v", got, err)
	}
	if h.sup.stopCalls == 0 {
		t.Fatalf("expected rollback to stop newly-booted daemon")
	}
	if ports, err := sandbox.ReadPortsRegistry(h.mgr.Layout.PortsPath()); err != nil || len(ports.Ports) != 0 {
		t.Fatalf("expected rollback to release allocated port, got %v, %v", ports.Ports, err)
	}
	reg, regErr := sandbox.ReadNamesRegistry(h.mgr.Layout.NamesPath())
	if regErr == nil {
		if _, exists := reg.Names["rollback-box"]; exists {
			t.Fatalf("expected names.json entry 'rollback-box' to be rolled back, still present: %v", reg.Names)
		}
	}
	if entries, rerr := os.ReadDir(filepath.Join(h.mgr.Layout.StateDir, "i")); rerr == nil && len(entries) > 0 {
		t.Fatalf("expected zero leftover <inst> dirs after auto-rollback, found %d", len(entries))
	}

	// Retry with KeepOnError: true -> still returns ExitRefusal (3), but preserves <inst> & names.json.
	_, err = h.mgr.Up(context.Background(), UpOptions{
		Name:        "keep-box",
		FromDump:    maliciousDump,
		KeepOnError: true,
	})
	if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
		t.Fatalf("expected ExitRefusal (3) with KeepOnError, got %d: %v", got, err)
	}
	reg, regErr = sandbox.ReadNamesRegistry(h.mgr.Layout.NamesPath())
	if regErr != nil {
		t.Fatalf("expected names.json to exist with KeepOnError: %v", regErr)
	}
	keptID, ok := reg.Names["keep-box"]
	if !ok {
		t.Fatalf("expected 'keep-box' preserved in names.json when KeepOnError=true")
	}
	if _, statErr := os.Stat(h.mgr.Layout.InstanceJSONPath(keptID)); statErr != nil {
		t.Fatalf("expected preserved instance.json for keep-box: %v", statErr)
	}
}

func TestUpPass3ClientErrorSanitizedAndRolledBack(t *testing.T) {
	t.Setenv(fakeClientHelperEnv, "sql-error")

	gate := func(_ context.Context, _ string, _ sandbox.GateOptions) (sandbox.GateResult, error) {
		return sandbox.GateResult{Provenance: "checked"}, nil
	}
	h := newTestHarness(t, gate)

	dumpPath := filepath.Join(h.rootDir, "broken.sql")
	if err := os.WriteFile(dumpPath, []byte("SELECT 1;\n"), 0o600); err != nil {
		t.Fatalf("write dump: %v", err)
	}

	_, err := h.mgr.Up(context.Background(), UpOptions{
		Name:     "sql-fail-box",
		FromDump: dumpPath,
	})
	if got := sandbox.ExitCode(err); got != sandbox.ExitRuntime {
		t.Fatalf("expected ExitRuntime (1) on client SQL failure, got %d: %v", got, err)
	}
	if strings.Contains(err.Error(), "SSN-123-45-6789") {
		t.Fatalf("error leaked unredacted SQL value: %v", err)
	}
	if entries, rerr := os.ReadDir(filepath.Join(h.mgr.Layout.StateDir, "i")); rerr == nil && len(entries) > 0 {
		t.Fatalf("expected auto-rollback on Pass 3 SQL failure, found %d leftover dirs", len(entries))
	}
}

// --- 5. Full 7-Step Up + Provenance + SnapAfterLoad ---

func TestUpFull7StepWithSnapAfterLoad(t *testing.T) {
	t.Setenv(fakeClientHelperEnv, "ok")

	gate := func(_ context.Context, _ string, opts sandbox.GateOptions) (sandbox.GateResult, error) {
		if opts.EvidencePath == "" {
			return sandbox.GateResult{Provenance: "checked"}, nil
		}
		return sandbox.GateResult{Provenance: "masked"}, nil
	}
	h := newTestHarness(t, gate)
	h.sup.portFallback = "port 23100 is in use by another program, the sandbox has port 23101 now"

	dumpPath := filepath.Join(h.rootDir, "masked.sql")
	if err := os.WriteFile(dumpPath, []byte("CREATE TABLE t (id INT);\nINSERT INTO t VALUES (1);\n"), 0o600); err != nil {
		t.Fatalf("write dump: %v", err)
	}

	res, err := h.mgr.Up(context.Background(), UpOptions{
		Name:          "shop",
		ProjectDir:    filepath.Join(h.rootDir, "proj-shop"),
		Engine:        "mysql@8.4",
		Database:      "shop_db",
		FromDump:      dumpPath,
		EvidencePath:  filepath.Join(h.rootDir, "masked.evidence.json"),
		SnapAfterLoad: "seeded",
	})
	if err != nil {
		t.Fatalf("Up failed: %v", err)
	}

	if res.Instance.Name != "shop" || res.Instance.Database != "shop_db" {
		t.Fatalf("unexpected instance metadata: %+v", res.Instance)
	}
	if res.Instance.Provenance != "masked" {
		t.Fatalf("expected provenance=%s, got %s", "masked", res.Instance.Provenance)
	}
	if res.RuntimeState.State != sandbox.StateRunning || res.RuntimeState.Port <= 0 {
		t.Fatalf("expected running runtime state, got %+v", res.RuntimeState)
	}
	creds, err := sandbox.ReadCredentials(res.CredentialsFile)
	if err != nil {
		t.Fatalf("ReadCredentials: %v", err)
	}
	if strings.Contains(res.DSNRedacted, creds.RWPassword) || strings.Contains(res.DSNRORedacted, creds.ROPassword) {
		t.Fatalf("UpResult leaked plaintext password in redacted DSNs")
	}
	if res.CopyMethod == "" {
		t.Fatalf("expected non-empty CopyMethod")
	}
	foundFallbackWarn := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "has port 23101 now") {
			foundFallbackWarn = true
		}
	}
	if !foundFallbackWarn {
		t.Fatalf("expected PortFallbackWarning in UpResult.Warnings, got %v", res.Warnings)
	}

	// Verify Step 7 --snap-after-load saved snapshot "seeded".
	snaps, err := h.mgr.SnapList(context.Background(), "shop")
	if err != nil {
		t.Fatalf("SnapList: %v", err)
	}
	if len(snaps) != 1 || snaps[0].Name != "seeded" || snaps[0].Provenance != "masked" {
		t.Fatalf("unexpected snapshots after --snap-after-load: %+v", snaps)
	}
}

// --- 6. Existing Running/Stopped/Crashed + Immutable Conflicts + Recreate ---

func TestUpExistingInstanceAttachRestartAndRecreate(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	res1, err := h.mgr.Up(ctx, UpOptions{
		Name:       "appbox",
		ProjectDir: filepath.Join(h.rootDir, "proj"),
		Engine:     "mysql@8.4",
		Database:   "app_v1",
		RAM:        "64M",
	})
	if err != nil {
		t.Fatalf("initial Up: %v", err)
	}
	initialStarts := h.sup.startCalls

	// Idempotent attach on running instance (exit 0, no extra boot).
	resAttach, err := h.mgr.Up(ctx, UpOptions{Name: "appbox"})
	if err != nil {
		t.Fatalf("idempotent attach Up: %v", err)
	}
	if resAttach.Action != UpAttached || resAttach.Instance.ID != res1.Instance.ID {
		t.Fatalf("expected Attached=true for same ID %s, got %+v", res1.Instance.ID, resAttach)
	}
	if h.sup.startCalls != initialStarts {
		t.Fatalf("idempotent attach must not call StartDetached again")
	}

	// Immutable flag conflicts on existing instance without --recreate -> ExitUsage (2).
	dumpPath := filepath.Join(h.rootDir, "other.sql")
	_ = os.WriteFile(dumpPath, []byte("SELECT 1;\n"), 0o600)
	otherLCTN := 2
	if res1.Instance.LCTN == 2 {
		otherLCTN = 1
	}

	for _, tc := range []struct {
		label string
		opts  UpOptions
	}{
		{"--from", UpOptions{Name: "appbox", FromDump: dumpPath}},
		{"--engine family", UpOptions{Name: "appbox", Engine: "mariadb@11.8"}},
		{"--engine series", UpOptions{Name: "appbox", Engine: "mysql@8.0"}},
		{"--db", UpOptions{Name: "appbox", Database: "different_db"}},
		{"--lower-case-table-names", UpOptions{Name: "appbox", LCTN: &otherLCTN}},
	} {
		// Override FS probe so otherLCTN passes upfront validation and reaches conflict check.
		h.mgr.ProbeFSCaseSensitive = func(string) (bool, error) { return false, nil }
		_, err := h.mgr.Up(ctx, tc.opts)
		if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
			t.Fatalf("%s on existing instance: got exit code %d, want ExitUsage (2) (err: %v)", tc.label, got, err)
		}
	}
	h.mgr.ProbeFSCaseSensitive = sandbox.ProbeFSCaseSensitive

	// Stop instance, then restart with mutable flags (RAM, CPUs, Timezone, SQLMode, TTL, IdleTTL).
	if _, err := h.mgr.Down(ctx, DownOptions{Name: "appbox"}); err != nil {
		t.Fatalf("Down: %v", err)
	}
	cpus := 2
	if runtime.GOOS == "darwin" {
		cpus = 0 // there is no --cpus, see TestCheckCPUs
	}
	resRestart, err := h.mgr.Up(ctx, UpOptions{
		Name:     "appbox",
		RAM:      "128M",
		CPUs:     cpus,
		Timezone: "-05:00",
		SQLMode:  "STRICT_ALL_TABLES",
		TTL:      "2h",
		IdleTTL:  "30m",
	})
	if err != nil {
		t.Fatalf("restart Up with mutable flags: %v", err)
	}
	if resRestart.Action == UpAttached || resRestart.Instance.ID != res1.Instance.ID {
		t.Fatalf("expected restart of same ID %s, got %+v", res1.Instance.ID, resRestart)
	}
	if resRestart.Instance.RAM != "128M" || resRestart.Instance.CPUs != cpus ||
		resRestart.Instance.Timezone != "-05:00" || resRestart.Instance.SQLMode != "STRICT_ALL_TABLES" ||
		resRestart.Instance.TTL != "2h" || resRestart.Instance.IdleTTL != "30m" {
		t.Fatalf("mutable flags not persisted on restart: %+v", resRestart.Instance)
	}

	// Save a snapshot, then verify --recreate refuses without --force (ExitUsage 2).
	if _, err := h.mgr.SnapSave(ctx, "appbox", snapshot.SaveOptions{Name: "snap1"}); err != nil {
		t.Fatalf("SnapSave: %v", err)
	}
	_, err = h.mgr.Up(ctx, UpOptions{
		Name:     "appbox",
		Recreate: true,
		Force:    false,
	})
	if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
		t.Fatalf("expected ExitUsage (2) on --recreate with snapshots and no --force, got %d: %v", got, err)
	}

	// --recreate WITH --force wipes snapshots, stops old daemon, frees old port, and creates fresh ID.
	resRecreated, err := h.mgr.Up(ctx, UpOptions{
		Name:       "appbox",
		ProjectDir: filepath.Join(h.rootDir, "proj"),
		Engine:     "mariadb@11.8",
		Database:   "app_v2",
		Recreate:   true,
		Force:      true,
	})
	if err != nil {
		t.Fatalf("Up --recreate --force: %v", err)
	}
	if resRecreated.Action != UpRecreated || resRecreated.Instance.ID == res1.Instance.ID {
		t.Fatalf("expected fresh recreated instance ID (old %s), got %+v", res1.Instance.ID, resRecreated)
	}
	if resRecreated.Instance.Engine != "mariadb" || resRecreated.Instance.Database != "app_v2" {
		t.Fatalf("recreated instance did not apply new immutable config: %+v", resRecreated.Instance)
	}
	if _, err := os.Stat(h.mgr.Layout.InstanceDir(res1.Instance.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected old instance directory %s removed after recreate", res1.Instance.ID)
	}
	snaps, err := h.mgr.SnapList(ctx, "appbox")
	if err != nil || len(snaps) != 0 {
		t.Fatalf("expected 0 snapshots after forced recreate, got %d (err=%v)", len(snaps), err)
	}
}

// --- 7. Cross-Directory CWD Basename Collision ---

func TestUpCrossDirectoryBasenameCollision(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	dirA := filepath.Join(h.rootDir, "teamA", "checkout")
	dirB := filepath.Join(h.rootDir, "teamB", "checkout")
	if err := os.MkdirAll(dirA, 0o755); err != nil {
		t.Fatalf("mkdir dirA: %v", err)
	}
	if err := os.MkdirAll(dirB, 0o755); err != nil {
		t.Fatalf("mkdir dirB: %v", err)
	}

	// First Up infers name "checkout" from dirA.
	resA, err := h.mgr.Up(ctx, UpOptions{ProjectDir: dirA})
	if err != nil {
		t.Fatalf("Up from dirA: %v", err)
	}
	if resA.Instance.Name != "checkout" {
		t.Fatalf("expected inferred name 'checkout', got %q", resA.Instance.Name)
	}

	// Second Up from same dirA attaches cleanly.
	resAttach, err := h.mgr.Up(ctx, UpOptions{ProjectDir: dirA})
	if err != nil || resAttach.Action != UpAttached {
		t.Fatalf("expected idempotent attach from same dirA, got attached=%v err=%v", resAttach.Action, err)
	}

	// Up from dirB (same basename "checkout", different path) fails closed with ExitUsage (2).
	_, err = h.mgr.Up(ctx, UpOptions{ProjectDir: dirB})
	if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
		t.Fatalf("expected ExitUsage (2) on cross-directory basename collision, got %d: %v", got, err)
	}
}

// --- 8. Down, Remove, List, Inspect, DSN, BuildExecEnv, MarkModified, SQLClientCommand ---

func TestLifecycleInspectionDSNExecAndMarkModified(t *testing.T) {
	t.Setenv(fakeClientHelperEnv, "ok")

	gate := func(_ context.Context, _ string, _ sandbox.GateOptions) (sandbox.GateResult, error) {
		return sandbox.GateResult{Provenance: "masked"}, nil
	}
	h := newTestHarness(t, gate)
	ctx := context.Background()

	dumpPath := filepath.Join(h.rootDir, "clean.sql")
	_ = os.WriteFile(dumpPath, []byte("SELECT 1;\n"), 0o600)

	alpha, err := h.mgr.Up(ctx, UpOptions{
		Name:         "alpha",
		FromDump:     dumpPath,
		EvidencePath: "masked.evidence.json",
		Database:     "alpha_db",
	})
	if err != nil {
		t.Fatalf("Up alpha: %v", err)
	}
	beta, err := h.mgr.Up(ctx, UpOptions{
		Name:     "beta",
		Database: "beta_db",
	})
	if err != nil {
		t.Fatalf("Up beta: %v", err)
	}

	// List returns sorted summaries.
	list, err := h.mgr.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 2 || list[0].Instance.Name != "alpha" || list[1].Instance.Name != "beta" {
		t.Fatalf("unexpected List result: %+v", list)
	}

	// Inspect returns redacted DSNs with no passwords.
	detail, err := h.mgr.Inspect(ctx, "alpha")
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	creds, err := sandbox.ReadCredentials(detail.CredentialsFile)
	if err != nil {
		t.Fatalf("ReadCredentials: %v", err)
	}
	if strings.Contains(detail.DSNRedacted, creds.RWPassword) || strings.Contains(detail.DSNRORedacted, creds.ROPassword) {
		t.Fatalf("Inspect leaked passwords in DSNs")
	}

	// DSN redaction vs --with-password across formats.
	dsnRedacted, err := h.mgr.DSN(ctx, DSNOptions{Name: "alpha", Role: sandbox.RoleRW, Format: "uri", WithPassword: false})
	if err != nil {
		t.Fatalf("DSN redacted: %v", err)
	}
	if !dsnRedacted.Redacted || strings.Contains(dsnRedacted.Formatted, creds.RWPassword) || dsnRedacted.Hint == "" {
		t.Fatalf("unexpected redacted DSN result: %+v", dsnRedacted)
	}
	dsnFull, err := h.mgr.DSN(ctx, DSNOptions{Name: "alpha", Role: sandbox.RoleRW, Format: "uri", WithPassword: true})
	if err != nil {
		t.Fatalf("DSN with-password: %v", err)
	}
	if dsnFull.Redacted || !strings.Contains(dsnFull.Formatted, creds.RWPassword) {
		t.Fatalf("expected password in WithPassword DSN: %+v", dsnFull)
	}

	// MarkModified: RoleRO preserves masked!
	_ = h.mgr.finishLoad(ctx, alpha.Instance.ID, "masked", nil)
	if err := h.mgr.MarkModified(ctx, "alpha", sandbox.RoleRO); err != nil {
		t.Fatalf("MarkModified(ro): %v", err)
	}
	instCheck, _ := sandbox.ReadInstance(h.mgr.Layout.InstanceJSONPath(alpha.Instance.ID))
	if instCheck.Provenance != "masked" {
		t.Fatalf("RoleRO must preserve masked, got %s", instCheck.Provenance)
	}

	// BuildExecEnv (RoleRO) preserves the provenance.
	roEnv, err := h.mgr.BuildExecEnv(ctx, "alpha", sandbox.RoleRO)
	if err != nil {
		t.Fatalf("BuildExecEnv(ro): %v", err)
	}
	roMap := envMap(roEnv)
	keys := []string{"DATABASE_URL", "DBBOX_DSN", "DBBOX_PASSWORD", "MYSQL_DB", "MYSQL_HOST", "MYSQL_PWD", "MYSQL_TCP_PORT", "MYSQL_USER"}
	if got := slices.Sorted(maps.Keys(roMap)); !slices.Equal(got, keys) {
		t.Fatalf("BuildExecEnv sets %q, want %q", got, keys)
	}
	for _, key := range keys {
		if roMap[key] == "" {
			t.Fatalf("BuildExecEnv: %s is empty", key)
		}
	}
	if roMap["DATABASE_URL"] == "" || roMap["DATABASE_URL"] != roMap["DBBOX_DSN"] {
		t.Fatalf("expected DATABASE_URL == DBBOX_DSN, got %v", roMap)
	}
	if roMap["MYSQL_USER"] != "dbbox_ro" || roMap["MYSQL_PWD"] != creds.ROPassword {
		t.Fatalf("unexpected RO credentials in BuildExecEnv: %v", roMap)
	}
	instCheck, _ = sandbox.ReadInstance(h.mgr.Layout.InstanceJSONPath(alpha.Instance.ID))
	if instCheck.Provenance != "masked" {
		t.Fatalf("BuildExecEnv(ro) must preserve masked, got %s", instCheck.Provenance)
	}

	// BuildExecEnv (RoleRW) downgrades the provenance to modified.
	rwEnv, err := h.mgr.BuildExecEnv(ctx, "alpha", sandbox.RoleRW)
	if err != nil {
		t.Fatalf("BuildExecEnv(rw): %v", err)
	}
	rwMap := envMap(rwEnv)
	if rwMap["DATABASE_URL"] == "" || rwMap["DATABASE_URL"] != rwMap["DBBOX_DSN"] {
		t.Fatalf("expected DATABASE_URL == DBBOX_DSN, got %v", rwMap)
	}
	instCheck, _ = sandbox.ReadInstance(h.mgr.Layout.InstanceJSONPath(alpha.Instance.ID))
	if instCheck.Provenance != sandbox.ProvenanceModified {
		t.Fatalf("BuildExecEnv(rw) must downgrade masked -> modified, got %s", instCheck.Provenance)
	}

	// MarkModified explicitly tested on a fresh masked instance (rw downgrades).
	_ = h.mgr.finishLoad(ctx, alpha.Instance.ID, "masked", nil)
	if err := h.mgr.MarkModified(ctx, "alpha", sandbox.RoleRW); err != nil {
		t.Fatalf("MarkModified(rw): %v", err)
	}
	instCheck, _ = sandbox.ReadInstance(h.mgr.Layout.InstanceJSONPath(alpha.Instance.ID))
	if instCheck.Provenance != sandbox.ProvenanceModified {
		t.Fatalf("MarkModified(rw) expected modified, got %s", instCheck.Provenance)
	}

	// SQLClientCommand: --defaults-file at argv[1], scrubs ambient MYSQL_PWD, downgrades provenance for rw.
	t.Setenv("MYSQL_PWD", "ambient-secret-must-be-scrubbed")
	_ = h.mgr.finishLoad(ctx, alpha.Instance.ID, "masked", nil)
	sqlSpec, err := h.mgr.SQLClientCommand(ctx, "alpha", sandbox.RoleRW)
	if err != nil {
		t.Fatalf("SQLClientCommand: %v", err)
	}
	if len(sqlSpec.Args) == 0 || !strings.HasPrefix(sqlSpec.Args[0], "--defaults-file=") {
		t.Fatalf("expected --defaults-file at Args[0], got %v", sqlSpec.Args)
	}
	if _, statErr := os.Stat(sqlSpec.DefaultsFile); statErr != nil {
		t.Fatalf("expected defaults file %q to exist: %v", sqlSpec.DefaultsFile, statErr)
	}
	sqlEnvMap := envMap(sqlSpec.Env)
	if _, leaked := sqlEnvMap["MYSQL_PWD"]; leaked {
		t.Fatalf("expected MYSQL_PWD scrubbed from SQLClientCommand.Env")
	}
	sqlSpec.Cleanup()
	if _, statErr := os.Stat(sqlSpec.DefaultsFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected Cleanup() to remove defaults file, stat err=%v", statErr)
	}
	instCheck, _ = sandbox.ReadInstance(h.mgr.Layout.InstanceJSONPath(alpha.Instance.ID))
	if instCheck.Provenance != sandbox.ProvenanceModified {
		t.Fatalf("SQLClientCommand(rw) must downgrade provenance to modified, got %s", instCheck.Provenance)
	}

	// Remove running instance refused without --force, succeeds with --force.
	err = h.mgr.Remove(ctx, "alpha", false)
	if got := sandbox.ExitCode(err); got != sandbox.ExitRuntime {
		t.Fatalf("expected ExitRuntime (1) removing running instance without --force, got %d: %v", got, err)
	}
	if err := h.mgr.Remove(ctx, "alpha", true); err != nil {
		t.Fatalf("Remove(alpha, force=true): %v", err)
	}
	if _, statErr := os.Stat(h.mgr.Layout.InstanceDir(alpha.Instance.ID)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected alpha dir removed")
	}

	// Down --all stops remaining beta; Down --rm removes beta cleanly.
	downAllRes, err := h.mgr.Down(ctx, DownOptions{All: true})
	if err != nil {
		t.Fatalf("Down --all: %v", err)
	}
	if len(downAllRes.Stopped) != 1 || downAllRes.Stopped[0] != "beta" {
		t.Fatalf("unexpected Down --all result: %+v", downAllRes)
	}
	// Idempotent Down on stopped instance with --rm removes it cleanly.
	downRmRes, err := h.mgr.Down(ctx, DownOptions{Name: "beta", Remove: true})
	if err != nil {
		t.Fatalf("Down --rm on stopped beta: %v", err)
	}
	if len(downRmRes.Removed) != 1 || downRmRes.Removed[0] != "beta" {
		t.Fatalf("unexpected Down --rm result: %+v", downRmRes)
	}
	if _, statErr := os.Stat(h.mgr.Layout.InstanceDir(beta.Instance.ID)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected beta dir removed after Down --rm")
	}
}

// --- 9. RunEphemeral Lifecycle & Unconditional Cleanup ---

func TestRunEphemeralLifecycleAndCleanup(t *testing.T) {
	t.Setenv(fakeClientHelperEnv, "ok")

	var gateErr error
	gate := func(_ context.Context, _ string, _ sandbox.GateOptions) (sandbox.GateResult, error) {
		if gateErr != nil {
			return sandbox.GateResult{}, gateErr
		}
		return sandbox.GateResult{Provenance: "checked"}, nil
	}
	h := newTestHarness(t, gate)
	ctx := context.Background()

	dumpPath := filepath.Join(h.rootDir, "eph.sql")
	_ = os.WriteFile(dumpPath, []byte("SELECT 1;\n"), 0o600)

	// Pass 1 refusal leaves zero ephemeral directories.
	gateErr = sandbox.NewExitError(sandbox.ExitRefusal, "blocked PII", nil)
	err := h.mgr.RunEphemeral(ctx, RunOptions{
		UpOptions: UpOptions{FromDump: dumpPath},
	}, nil)
	if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
		t.Fatalf("expected ExitRefusal (3) in RunEphemeral, got %d: %v", got, err)
	}
	if entries, rerr := os.ReadDir(filepath.Join(h.mgr.Layout.StateDir, "i")); rerr == nil && len(entries) > 0 {
		t.Fatalf("expected zero ephemeral dirs after Pass 1 refusal, found %d", len(entries))
	}

	// Successful RunEphemeral loads dump, passes live UpResult + env, and deletes <inst> on exit.
	gateErr = nil
	var capturedID string
	var sawReady bool
	err = h.mgr.RunEphemeral(ctx, RunOptions{
		UpOptions: UpOptions{FromDump: dumpPath},
	}, func(res UpResult, env []string) error {
		sawReady = true
		capturedID = res.Instance.ID
		if !res.Instance.Ephemeral {
			t.Errorf("expected Ephemeral=true")
		}
		if res.Instance.Provenance != "checked" {
			t.Errorf("expected the provenance of the gate, got %s", res.Instance.Provenance)
		}
		em := envMap(env)
		if em["DATABASE_URL"] == "" || em["DBBOX_DSN"] == "" {
			t.Errorf("expected DATABASE_URL and DBBOX_DSN in ephemeral env, got %v", em)
		}
		if _, statErr := os.Stat(h.mgr.Layout.InstanceDir(capturedID)); statErr != nil {
			t.Errorf("expected ephemeral dir to exist while onReady runs: %v", statErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunEphemeral: %v", err)
	}
	if !sawReady || capturedID == "" {
		t.Fatalf("onReady callback did not execute")
	}
	if _, statErr := os.Stat(h.mgr.Layout.InstanceDir(capturedID)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected ephemeral instance dir %q deleted unconditionally after return", capturedID)
	}
	if _, statErr := os.Stat(h.mgr.Layout.NamesPath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("ephemeral run must not register in names.json")
	}
}

// --- 10. Prune: Restore Intent Reconciliation, Locked Skip, Aged Removal & Dangling GC ---

func TestPruneIntentReconcileLockedSkipAndDanglingGC(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	// 1. Instance with interrupted restore.intent.json (crashed between Step 5a and 5b):
	//    data/ missing, data.prev-aaa111 holds precious live data, data.next-aaa111 is incomplete.
	resIntent, err := h.mgr.Up(ctx, UpOptions{Name: "intent-box"})
	if err != nil {
		t.Fatalf("Up intent-box: %v", err)
	}
	if _, err := h.mgr.Down(ctx, DownOptions{Name: "intent-box"}); err != nil {
		t.Fatalf("Down intent-box: %v", err)
	}
	intentInstDir := h.mgr.Layout.InstanceDir(resIntent.Instance.ID)
	prevDir := filepath.Join(intentInstDir, "data.prev-aaa111")
	nextDir := filepath.Join(intentInstDir, "data.next-aaa111")
	if err := os.WriteFile(filepath.Join(h.mgr.Layout.DataDir(resIntent.Instance.ID), "precious.txt"), []byte("keep-me"), 0o600); err != nil {
		t.Fatalf("write precious file: %v", err)
	}
	if err := os.Rename(h.mgr.Layout.DataDir(resIntent.Instance.ID), prevDir); err != nil {
		t.Fatalf("simulate Step 5a rename: %v", err)
	}
	if err := os.MkdirAll(nextDir, 0o700); err != nil {
		t.Fatalf("create data.next: %v", err)
	}
	if err := sandbox.WriteRestoreIntent(h.mgr.Layout.RestoreIntentPath(resIntent.Instance.ID), sandbox.RestoreIntent{
		SchemaVersion: sandbox.StateSchemaVersion,
		SnapshotName:  "s1",
		PrevDir:       "data.prev-aaa111",
		NextDir:       "data.next-aaa111",
		Provenance:    sandbox.ProvenanceEmpty,
		CreatedAt:     h.now,
	}); err != nil {
		t.Fatalf("WriteRestoreIntent: %v", err)
	}
	// Also create an unrelated orphan .tmp dir inside intent-box.
	orphanTmp := filepath.Join(intentInstDir, "snapshots", ".tmp-0123456789ab")
	if err := os.MkdirAll(orphanTmp, 0o700); err != nil {
		t.Fatalf("mkdir orphanTmp: %v", err)
	}

	// 2. Locked instance whose instance.lock is actively held -> Prune must skip it!
	resLocked, err := h.mgr.Up(ctx, UpOptions{Name: "locked-box"})
	if err != nil {
		t.Fatalf("Up locked-box: %v", err)
	}
	if _, err := h.mgr.Down(ctx, DownOptions{Name: "locked-box"}); err != nil {
		t.Fatalf("Down locked-box: %v", err)
	}
	heldLock, ok, err := flock.TryAcquire(h.mgr.Layout.InstanceLockPath(resLocked.Instance.ID))
	if err != nil || !ok {
		t.Fatalf("acquire lock for locked-box: ok=%v err=%v", ok, err)
	}
	defer func() { _ = heldLock.Release() }()

	// 3. Aged stopped instance (all timestamps 10 days ago) vs recently updated stopped instance.
	resAged, err := h.mgr.Up(ctx, UpOptions{Name: "aged-box"})
	if err != nil {
		t.Fatalf("Up aged-box: %v", err)
	}
	if _, err := h.mgr.Down(ctx, DownOptions{Name: "aged-box"}); err != nil {
		t.Fatalf("Down aged-box: %v", err)
	}
	tenDaysAgo := h.now.Add(-10 * 24 * time.Hour)
	agedInst, _ := sandbox.ReadInstance(h.mgr.Layout.InstanceJSONPath(resAged.Instance.ID))
	agedInst.CreatedAt = tenDaysAgo
	agedInst.UpdatedAt = tenDaysAgo
	_ = sandbox.WriteInstance(h.mgr.Layout.InstanceJSONPath(resAged.Instance.ID), agedInst)
	agedRT, _ := h.sup.Status(ctx, resAged.Instance)
	agedRT.StartedAt = tenDaysAgo
	agedRT.StoppedAt = tenDaysAgo
	h.sup.mu.Lock()
	h.sup.states[resAged.Instance.ID] = agedRT
	h.sup.mu.Unlock()
	_ = sandbox.WriteRuntimeState(h.mgr.Layout.RuntimeJSONPath(resAged.Instance.ID), agedRT)

	// 4. Inject dangling names.json entry + dead PID reservation in ports.json.
	namesReg, err := sandbox.ReadNamesRegistry(h.mgr.Layout.NamesPath())
	if err != nil {
		t.Fatalf("ReadNamesRegistry: %v", err)
	}
	namesReg.Names["ghost-box"] = "zzzz9999"
	if err := sandbox.WriteNamesRegistry(h.mgr.Layout.NamesPath(), namesReg); err != nil {
		t.Fatalf("WriteNamesRegistry: %v", err)
	}
	if err := sandbox.WritePortsRegistry(h.mgr.Layout.PortsPath(), sandbox.PortsRegistry{
		SchemaVersion: sandbox.StateSchemaVersion,
		Ports: map[int]sandbox.PortReservation{
			23555: {
				Port:          23555,
				InstanceID:    "zzzz9999",
				SupervisorPID: 99999999,
				DBPID:         99999998,
				ReservedAt:    h.now.Add(-time.Hour),
			},
		},
	}); err != nil {
		t.Fatalf("WritePortsRegistry: %v", err)
	}

	// DryRun first: reports actions without mutating anything!
	dryRes, err := h.mgr.Prune(ctx, PruneOptions{OlderThan: 7 * 24 * time.Hour, DryRun: true})
	if err != nil {
		t.Fatalf("Prune(DryRun): %v", err)
	}
	if len(dryRes.SkippedLocked) != 1 || dryRes.SkippedLocked[0] != resLocked.Instance.Name {
		t.Fatalf("expected locked-box skipped in DryRun, got %+v", dryRes)
	}
	if len(dryRes.ReconciledIntents) != 1 || dryRes.ReconciledIntents[0] != resIntent.Instance.ID {
		t.Fatalf("expected intent-box reported for reconciliation in DryRun, got %+v", dryRes)
	}
	if len(dryRes.RemovedInstances) != 1 || dryRes.RemovedInstances[0] != "aged-box" {
		t.Fatalf("expected aged-box reported for removal in DryRun, got %+v", dryRes)
	}
	if len(dryRes.PrunedDanglingNames) != 1 || dryRes.PrunedDanglingNames[0] != "ghost-box" {
		t.Fatalf("expected ghost-box in DryRun PrunedDanglingNames, got %+v", dryRes)
	}
	if dryRes.PrunedPortCount != 1 {
		t.Fatalf("expected 1 dead port in DryRun, got %d", dryRes.PrunedPortCount)
	}
	// Verify DryRun left restore.intent.json and aged-box untouched.
	if _, err := os.Stat(h.mgr.Layout.RestoreIntentPath(resIntent.Instance.ID)); err != nil {
		t.Fatalf("DryRun must not modify restore.intent.json")
	}
	if _, err := os.Stat(h.mgr.Layout.InstanceDir(resAged.Instance.ID)); err != nil {
		t.Fatalf("DryRun must not remove aged-box")
	}

	// Real Prune execution!
	pruneRes, err := h.mgr.Prune(ctx, PruneOptions{OlderThan: 7 * 24 * time.Hour, DryRun: false})
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if len(pruneRes.SkippedLocked) != 1 || pruneRes.SkippedLocked[0] != resLocked.Instance.Name {
		t.Fatalf("expected locked-box skipped, got %+v", pruneRes)
	}
	// Verify restore.intent.json rolled back prev -> data with ZERO data loss!
	gotData, err := os.ReadFile(filepath.Join(h.mgr.Layout.DataDir(resIntent.Instance.ID), "precious.txt"))
	if err != nil || string(gotData) != "keep-me" {
		t.Fatalf("expected precious.txt rolled back to live data/, got %q err=%v", string(gotData), err)
	}
	if _, err := os.Stat(h.mgr.Layout.RestoreIntentPath(resIntent.Instance.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected restore.intent.json removed after reconciliation")
	}
	if _, err := os.Stat(orphanTmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected orphan .tmp dir removed")
	}
	// Aged instance removed; locked & fresh intent-box preserved.
	if _, err := os.Stat(h.mgr.Layout.InstanceDir(resAged.Instance.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected aged-box removed")
	}
	if _, err := os.Stat(h.mgr.Layout.InstanceDir(resLocked.Instance.ID)); err != nil {
		t.Fatalf("expected locked-box preserved")
	}
	// Dangling names (ghost-box + newly removed aged-box) GC'd from names.json!
	namesAfter, err := sandbox.ReadNamesRegistry(h.mgr.Layout.NamesPath())
	if err != nil {
		t.Fatalf("ReadNamesRegistry after prune: %v", err)
	}
	if _, ok := namesAfter.Names["ghost-box"]; ok {
		t.Fatalf("expected ghost-box pruned from names.json")
	}
	if _, ok := namesAfter.Names["aged-box"]; ok {
		t.Fatalf("expected aged-box pruned from names.json")
	}
	if _, ok := namesAfter.Names["intent-box"]; !ok {
		t.Fatalf("expected intent-box preserved in names.json")
	}
	// Dead port reservation pruned from ports.json!
	portsAfter, err := sandbox.ReadPortsRegistry(h.mgr.Layout.PortsPath())
	if err != nil {
		t.Fatalf("ReadPortsRegistry after prune: %v", err)
	}
	if len(portsAfter.Ports) != 0 {
		t.Fatalf("expected dead port reservation pruned, remaining: %+v", portsAfter.Ports)
	}
}

// --- 11. Snapshot & Engine/Supervisor Pass-Through Delegation ---

func TestSnapshotAndPassThroughWrappers(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	res, err := h.mgr.Up(ctx, UpOptions{Name: "snapbox"})
	if err != nil {
		t.Fatalf("Up snapbox: %v", err)
	}

	markerFile := filepath.Join(h.mgr.Layout.DataDir(res.Instance.ID), "marker.txt")
	if err := os.WriteFile(markerFile, []byte("v1"), 0o600); err != nil {
		t.Fatalf("write marker v1: %v", err)
	}

	saveRes, err := h.mgr.SnapSave(ctx, "snapbox", snapshot.SaveOptions{Name: "v1"})
	if err != nil {
		t.Fatalf("SnapSave: %v", err)
	}
	if !saveRes.WasRunning || !saveRes.Restarted {
		t.Fatalf("expected running instance to quiesce and restart on SnapSave: %+v", saveRes)
	}

	// Mutate live data, then restore snapshot v1.
	if err := os.WriteFile(markerFile, []byte("v2-mutated"), 0o600); err != nil {
		t.Fatalf("write marker v2: %v", err)
	}
	restoreRes, err := h.mgr.SnapRestore(ctx, "snapbox", snapshot.RestoreOptions{Name: "v1"})
	if err != nil {
		t.Fatalf("SnapRestore: %v", err)
	}
	if !restoreRes.WasRunning || !restoreRes.Restarted {
		t.Fatalf("expected running instance to restart on SnapRestore: %+v", restoreRes)
	}
	got, err := os.ReadFile(markerFile)
	if err != nil || string(got) != "v1" {
		t.Fatalf("expected restored marker 'v1', got %q (err=%v)", string(got), err)
	}

	if err := h.mgr.SnapRemove(ctx, "snapbox", "v1"); err != nil {
		t.Fatalf("SnapRemove: %v", err)
	}
	snaps, err := h.mgr.SnapList(ctx, "snapbox")
	if err != nil || len(snaps) != 0 {
		t.Fatalf("expected 0 snapshots after SnapRemove, got %d (err=%v)", len(snaps), err)
	}

	// Engine & supervisor pass-through delegation.
	if _, err := h.mgr.EngineInstall(ctx, "mysql@8.4"); err != nil {
		t.Fatalf("EngineInstall: %v", err)
	}
	if _, err := h.mgr.EngineList(); err != nil {
		t.Fatalf("EngineList: %v", err)
	}
	if manifest, err := h.mgr.EngineAvailable(); err != nil || manifest == nil || len(manifest.Engines) == 0 {
		t.Fatalf("EngineAvailable: manifest=%v err=%v", manifest, err)
	}
	if _, err := h.mgr.EngineVerify(ctx); err != nil {
		t.Fatalf("EngineVerify: %v", err)
	}
	if _, err := h.mgr.EngineRemove(ctx, "mysql@8.4", EngineRemoveOptions{PruneTemplates: true}); err != nil {
		t.Fatalf("EngineRemove: %v", err)
	}
	if err := h.mgr.RunSupervisorLoop(ctx, res.Instance.ID, 0); err != nil {
		t.Fatalf("RunSupervisorLoop: %v", err)
	}
	if err := h.mgr.RunWatchdogLoop(ctx, res.Instance.ID, 0); err != nil {
		t.Fatalf("RunWatchdogLoop: %v", err)
	}
	if h.eng.installCalls != 1 || h.eng.listCalls != 1 || h.eng.verifyCalls != 1 || h.eng.removeCalls != 1 {
		t.Fatalf("engine pass-through call counts unexpected: %+v", h.eng)
	}
	if h.sup.supLoopCalls != 1 || h.sup.watchLoopCalls != 1 {
		t.Fatalf("supervisor loop pass-through call counts unexpected: sup=%d watch=%d", h.sup.supLoopCalls, h.sup.watchLoopCalls)
	}
}

func TestEdgeCasesCrashedRestartStdinDumpAndTemplateFailure(t *testing.T) {
	t.Setenv(fakeClientHelperEnv, "ok")
	ctx := context.Background()

	// 1. Step 3 EngineManager.Resolve failure leaves ZERO names.json / <inst>.
	hFail := newTestHarness(t, nil)
	hFail.eng.resolveErr = sandbox.NewExitError(sandbox.ExitRuntime, "offline cache miss", nil)
	_, err := hFail.mgr.Up(ctx, UpOptions{Name: "offline-box", Offline: true})
	if got := sandbox.ExitCode(err); got != sandbox.ExitRuntime {
		t.Fatalf("expected ExitRuntime (1) on engine resolve failure, got %d: %v", got, err)
	}
	if _, statErr := os.Stat(hFail.mgr.Layout.NamesPath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected zero names.json after Step 3 failure")
	}

	// 2. --from - streams from Stdin cleanly with unverified-local provenance.
	h := newTestHarness(t, nil)
	resStdin, err := h.mgr.Up(ctx, UpOptions{
		Name:     "stdin-box",
		FromDump: "-",
		Stdin:    strings.NewReader("CREATE TABLE s (id INT);\n"),
	})
	if err != nil {
		t.Fatalf("Up --from -: %v", err)
	}
	if resStdin.Instance.Provenance != sandbox.ProvenanceUnverifiedLocal {
		t.Fatalf("expected unverified-local provenance for stdin dump, got %s", resStdin.Instance.Provenance)
	}

	// 3. All 6 DSN formats succeed with redaction and with-password; unknown format returns ExitUsage (2).
	creds, err := sandbox.ReadCredentials(resStdin.CredentialsFile)
	if err != nil {
		t.Fatalf("ReadCredentials: %v", err)
	}
	for _, format := range []string{"uri", "go", "jdbc", "env", "shell", "json"} {
		redacted, err := h.mgr.DSN(ctx, DSNOptions{Name: "stdin-box", Role: sandbox.RoleRW, Format: format, WithPassword: false})
		if err != nil {
			t.Fatalf("DSN(%s, redacted): %v", format, err)
		}
		if strings.Contains(redacted.Formatted, creds.RWPassword) {
			t.Fatalf("DSN(%s, redacted) leaked password: %s", format, redacted.Formatted)
		}
		full, err := h.mgr.DSN(ctx, DSNOptions{Name: "stdin-box", Role: sandbox.RoleRW, Format: format, WithPassword: true})
		if err != nil {
			t.Fatalf("DSN(%s, full): %v", format, err)
		}
		if !strings.Contains(full.Formatted, creds.RWPassword) {
			t.Fatalf("DSN(%s, full) missing password: %s", format, full.Formatted)
		}
	}
	_, err = h.mgr.DSN(ctx, DSNOptions{Name: "stdin-box", Format: "yaml"})
	if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
		t.Fatalf("expected ExitUsage (2) on unsupported DSN format, got %d: %v", got, err)
	}

	// 4. Crashed instance restart surfaces crash warning and preserves instance ID.
	h.sup.mu.Lock()
	crashedRT := h.sup.states[resStdin.Instance.ID]
	crashedRT.State = sandbox.StateCrashed
	crashedRT.LastCrashSummary = "daemon exited unexpectedly (exit code 137)"
	h.sup.states[resStdin.Instance.ID] = crashedRT
	h.sup.mu.Unlock()
	_ = sandbox.WriteRuntimeState(h.mgr.Layout.RuntimeJSONPath(resStdin.Instance.ID), crashedRT)

	resRecovered, err := h.mgr.Up(ctx, UpOptions{Name: "stdin-box"})
	if err != nil {
		t.Fatalf("Up recovering crashed instance: %v", err)
	}
	if resRecovered.Instance.ID != resStdin.Instance.ID {
		t.Fatalf("crashed restart must keep same ID %s, got %s", resStdin.Instance.ID, resRecovered.Instance.ID)
	}
	foundCrashWarn := false
	for _, w := range resRecovered.Warnings {
		if strings.Contains(w, "exit code 137") {
			foundCrashWarn = true
		}
	}
	if !foundCrashWarn {
		t.Fatalf("expected prior crash warning in %v", resRecovered.Warnings)
	}

	// 5. Prune never removes a running instance even when its timestamp is older than OlderThan.
	oldInst, _ := sandbox.ReadInstance(h.mgr.Layout.InstanceJSONPath(resStdin.Instance.ID))
	oldInst.CreatedAt = h.now.Add(-30 * 24 * time.Hour)
	oldInst.UpdatedAt = h.now.Add(-30 * 24 * time.Hour)
	_ = sandbox.WriteInstance(h.mgr.Layout.InstanceJSONPath(resStdin.Instance.ID), oldInst)
	pruneRes, err := h.mgr.Prune(ctx, PruneOptions{OlderThan: 24 * time.Hour})
	if err != nil {
		t.Fatalf("Prune with running aged instance: %v", err)
	}
	if len(pruneRes.RemovedInstances) != 0 {
		t.Fatalf("Prune must never remove running instances, removed: %v", pruneRes.RemovedInstances)
	}

	// 6. Up with Ephemeral: true invokes OnEphemeralReady and cleans up <inst>.
	var ephID string
	_, err = h.mgr.Up(ctx, UpOptions{
		Ephemeral: true,
		OnEphemeralReady: func(r UpResult) error {
			ephID = r.Instance.ID
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Up(Ephemeral: true): %v", err)
	}
	if ephID == "" {
		t.Fatalf("expected OnEphemeralReady to receive ephemeral ID")
	}
	if _, statErr := os.Stat(h.mgr.Layout.InstanceDir(ephID)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected ephemeral dir %s cleaned up after Up(Ephemeral: true)", ephID)
	}
}

// --- 12. Review Regression Tests (Concurrency, Validation, Orphan Prune, Security) ---

func TestConcurrentUpPruneLockedInFlightCreation(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	// Simulate an in-flight Up holding Tier 2 instance.lock after registering
	// names.json but BEFORE writing instance.json.
	inFlightID := "infl1234"
	inFlightDir := h.mgr.Layout.InstanceDir(inFlightID)
	if err := sandbox.EnsureOwnerOnlyDir(inFlightDir); err != nil {
		t.Fatalf("EnsureOwnerOnlyDir: %v", err)
	}
	ilock, ok, err := flock.TryAcquire(h.mgr.Layout.InstanceLockPath(inFlightID))
	if err != nil || !ok {
		t.Fatalf("TryAcquire in-flight lock: ok=%v err=%v", ok, err)
	}
	defer func() { _ = ilock.Release() }()

	if err := sandbox.WriteNamesRegistry(h.mgr.Layout.NamesPath(), sandbox.NamesRegistry{
		SchemaVersion: sandbox.StateSchemaVersion,
		Names: map[string]string{
			"creating-box": inFlightID,
		},
	}); err != nil {
		t.Fatalf("WriteNamesRegistry: %v", err)
	}

	// Prune (DryRun and real) MUST NOT treat creating-box as dangling while locked!
	dryRes, err := h.mgr.Prune(ctx, PruneOptions{DryRun: true})
	if err != nil {
		t.Fatalf("Prune(DryRun): %v", err)
	}
	if len(dryRes.PrunedDanglingNames) != 0 {
		t.Fatalf("DryRun Prune must not report locked in-flight entry as dangling: %+v", dryRes)
	}
	realRes, err := h.mgr.Prune(ctx, PruneOptions{DryRun: false})
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if len(realRes.PrunedDanglingNames) != 0 {
		t.Fatalf("Prune must not delete locked in-flight entry from names.json: %+v", realRes)
	}

	// Concurrent Up on the same name must fail closed with ExitUsage (2)
	// "sandbox creation already in progress" and preserve names.json!
	_, err = h.mgr.Up(ctx, UpOptions{Name: "creating-box"})
	if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
		t.Fatalf("expected ExitUsage (2) on concurrent in-flight creation, got %d: %v", got, err)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "already in progress") {
		t.Fatalf("expected 'already in progress' message, got: %v", err)
	}
	regAfter, err := sandbox.ReadNamesRegistry(h.mgr.Layout.NamesPath())
	if err != nil {
		t.Fatalf("ReadNamesRegistry: %v", err)
	}
	if regAfter.Names["creating-box"] != inFlightID {
		t.Fatalf("in-flight names.json mapping was lost or overwritten: %+v", regAfter.Names)
	}
}

func TestUpAttachWithoutOptionsAndExistingEngineDirValidation(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	// Create existing MariaDB instance with non-default DB & RAM.
	res, err := h.mgr.Up(ctx, UpOptions{
		Name:     "maria-shop",
		Engine:   "mariadb@11.8",
		Database: "shop",
		RAM:      "128M",
	})
	if err != nil {
		t.Fatalf("initial mariadb Up: %v", err)
	}

	// Attaching with no options but an ambient DefaultEngine ("mysql@8.4")
	// MUST succeed without triggering spurious immutable-flag conflicts!
	attached, err := h.mgr.Up(ctx, UpOptions{
		Name:             "maria-shop",
		DefaultEngine:    "mysql@8.4",
		DefaultEngineDir: filepath.Join(h.rootDir, "ambient-engine-dir"),
	})
	if err != nil {
		t.Fatalf("attach without options failed: %v", err)
	}
	if attached.Action != UpAttached || attached.Instance.Engine != "mariadb" || attached.Instance.Database != "shop" {
		t.Fatalf("unexpected attached result: %+v", attached)
	}

	// Stop instance and test upExisting rejecting wrong-family --engine-dir
	// BEFORE mutating instance.json!
	if _, err := h.mgr.Down(ctx, DownOptions{Name: "maria-shop"}); err != nil {
		t.Fatalf("Down: %v", err)
	}
	badDir := filepath.Join(h.rootDir, "wrong-family-dir")
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatalf("mkdir badDir: %v", err)
	}
	h.eng.resolveErr = sandbox.NewExitError(sandbox.ExitUsage, "engine family mismatch: provides mysql, requested mariadb", nil)
	_, err = h.mgr.Up(ctx, UpOptions{
		Name:      "maria-shop",
		EngineDir: badDir,
	})
	if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
		t.Fatalf("expected ExitUsage (2) for wrong-family --engine-dir on existing instance, got %d: %v", got, err)
	}
	instOnDisk, err := sandbox.ReadInstance(h.mgr.Layout.InstanceJSONPath(res.Instance.ID))
	if err != nil {
		t.Fatalf("ReadInstance: %v", err)
	}
	if instOnDisk.EngineDir != "" {
		t.Fatalf("upExisting corrupted instance.json EngineDir=%q after validation failure", instOnDisk.EngineDir)
	}
}

func TestRecreatePreValidatesFromDumpBeforeWiping(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	orig, err := h.mgr.Up(ctx, UpOptions{Name: "precious-box"})
	if err != nil {
		t.Fatalf("initial Up: %v", err)
	}
	markerPath := filepath.Join(h.mgr.Layout.DataDir(orig.Instance.ID), "alive.txt")
	if err := os.WriteFile(markerPath, []byte("intact"), 0o600); err != nil {
		t.Fatalf("write marker: %v", err)
	}

	// Missing --from file -> ExitRuntime (1), existing sandbox untouched!
	_, err = h.mgr.Up(ctx, UpOptions{
		Name:     "precious-box",
		Recreate: true,
		FromDump: filepath.Join(h.rootDir, "missing.sql"),
	})
	if got := sandbox.ExitCode(err); got != sandbox.ExitRuntime {
		t.Fatalf("expected ExitRuntime (1) on missing --from file, got %d: %v", got, err)
	}

	// Directory passed as --from -> ExitUsage (2), existing sandbox untouched!
	dirDump := filepath.Join(h.rootDir, "not-a-file")
	if err := os.MkdirAll(dirDump, 0o755); err != nil {
		t.Fatalf("mkdir dirDump: %v", err)
	}
	_, err = h.mgr.Up(ctx, UpOptions{
		Name:     "precious-box",
		Recreate: true,
		FromDump: dirDump,
	})
	if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
		t.Fatalf("expected ExitUsage (2) on directory --from path, got %d: %v", got, err)
	}

	// Confirm original sandbox was NEVER stopped or wiped!
	if h.sup.stopCalls != 0 {
		t.Fatalf("expected 0 Stop calls when --from pre-validation failed, got %d", h.sup.stopCalls)
	}
	gotBytes, err := os.ReadFile(markerPath)
	if err != nil || string(gotBytes) != "intact" {
		t.Fatalf("existing sandbox data was damaged: %q err=%v", string(gotBytes), err)
	}
}

func TestPruneStopsOrphanedDaemonAndRespectsMaxTimestamp(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	// 1. Orphaned daemon: running DBPID with a DEAD SupervisorPID (macOS Mode B SIGKILL case).
	orphanRes, err := h.mgr.Up(ctx, UpOptions{Name: "orphan-box"})
	if err != nil {
		t.Fatalf("Up orphan-box: %v", err)
	}
	h.sup.mu.Lock()
	orphanRT := h.sup.states[orphanRes.Instance.ID]
	orphanRT.SupervisorPID = 99999999 // Guaranteed dead PID.
	orphanRT.SupervisorStartID = "12345"
	h.sup.states[orphanRes.Instance.ID] = orphanRT
	h.sup.mu.Unlock()
	_ = sandbox.WriteRuntimeState(h.mgr.Layout.RuntimeJSONPath(orphanRes.Instance.ID), orphanRT)

	// 2. Recently-restored stopped sandbox: StoppedAt is 10 days old, but
	//    instance.json UpdatedAt is now -> Prune(--older-than 7d) MUST keep it!
	restoredRes, err := h.mgr.Up(ctx, UpOptions{Name: "restored-box"})
	if err != nil {
		t.Fatalf("Up restored-box: %v", err)
	}
	if _, err := h.mgr.Down(ctx, DownOptions{Name: "restored-box"}); err != nil {
		t.Fatalf("Down restored-box: %v", err)
	}
	tenDaysAgo := h.now.Add(-10 * 24 * time.Hour)
	restoredInst, _ := sandbox.ReadInstance(h.mgr.Layout.InstanceJSONPath(restoredRes.Instance.ID))
	restoredInst.CreatedAt = tenDaysAgo
	restoredInst.UpdatedAt = h.now // Recently restored!
	_ = sandbox.WriteInstance(h.mgr.Layout.InstanceJSONPath(restoredRes.Instance.ID), restoredInst)
	restoredRT, _ := h.sup.Status(ctx, restoredRes.Instance)
	restoredRT.StartedAt = tenDaysAgo
	restoredRT.StoppedAt = tenDaysAgo
	h.sup.mu.Lock()
	h.sup.states[restoredRes.Instance.ID] = restoredRT
	h.sup.mu.Unlock()
	_ = sandbox.WriteRuntimeState(h.mgr.Layout.RuntimeJSONPath(restoredRes.Instance.ID), restoredRT)

	// DryRun reports orphan without stopping it.
	stopsBefore := h.sup.stopCalls
	dryRes, err := h.mgr.Prune(ctx, PruneOptions{OlderThan: 7 * 24 * time.Hour, DryRun: true})
	if err != nil {
		t.Fatalf("Prune(DryRun): %v", err)
	}
	if len(dryRes.StoppedOrphans) != 1 || dryRes.StoppedOrphans[0] != "orphan-box" {
		t.Fatalf("expected orphan-box in DryRun StoppedOrphans, got %+v", dryRes)
	}
	if h.sup.stopCalls != stopsBefore {
		t.Fatalf("DryRun must not invoke Supervisor.Stop")
	}
	if len(dryRes.RemovedInstances) != 0 {
		t.Fatalf("recently restored sandbox must not be flagged for removal: %+v", dryRes.RemovedInstances)
	}

	// Real Prune stops orphan-box, releases its port, and preserves restored-box!
	portsReleasedBefore := len(h.sup.releasedPorts)
	realRes, err := h.mgr.Prune(ctx, PruneOptions{OlderThan: 7 * 24 * time.Hour, DryRun: false})
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if len(realRes.StoppedOrphans) != 1 || realRes.StoppedOrphans[0] != "orphan-box" {
		t.Fatalf("expected orphan-box in StoppedOrphans, got %+v", realRes)
	}
	if h.sup.stopCalls != stopsBefore+1 {
		t.Fatalf("expected Supervisor.Stop called once for orphan-box, got %d", h.sup.stopCalls-stopsBefore)
	}
	if len(h.sup.releasedPorts) <= portsReleasedBefore {
		t.Fatalf("expected orphan-box port released after stopping orphan")
	}
	if len(realRes.RemovedInstances) != 0 {
		t.Fatalf("restored-box with recent UpdatedAt must not be removed: %+v", realRes.RemovedInstances)
	}
	if _, statErr := os.Stat(h.mgr.Layout.InstanceDir(restoredRes.Instance.ID)); statErr != nil {
		t.Fatalf("expected restored-box preserved on disk: %v", statErr)
	}
}

func TestValidateExtraSQLClientArgsAndHardening(t *testing.T) {
	blocked := [][]string{
		{"--host=10.0.0.1"},
		{"--host", "10.0.0.1"},
		{"-h", "10.0.0.1"},
		{"-h10.0.0.1"},
		{"--port=3306"},
		{"-P3306"},
		{"-vP3306"},
		{"--socket=/tmp/other.sock"},
		{"-S/tmp/other.sock"},
		{"--protocol=SOCKET"},
		{"--user=root"},
		{"-uroot"},
		{"-Bufoo"},
		{"--password=secret"},
		{"-p"},
		{"-psecret"},
		{"--local-infile=1"},
		{"--local_infile=1"},
		{"--loose-local-infile=1"},
		{"--defaults-file=/etc/my.cnf"},
		{"--defaults-extra-file=/tmp/evil.cnf"},
		{"--defaults-group-suffix=prod"},
		{"--login-path=prod"},
		{"--ssl-mode=DISABLED"},
		{"--skip-ssl"},
		{"--ssl-verify-server-cert=0"},
		{"--skip-ssl-verify-server-cert"},
		{"--ssl-ca=/tmp/rogue.pem"},
		{"--ssl-cert=/tmp/c.pem"},
		{"--ssl-key=/tmp/k.pem"},
		{"--tls-version=TLSv1.2"},
		{"--no-defaults"},
		{"--pipe"},
		{"-W"},
		{"-vW"},
		// skipNext desync payloads via loose-/skip-/disable- prefixes
		{"--loose-skip-tee", "--host=10.0.0.1"},
		{"--loose-disable-execute", "--local-infile=1"},
		{"--skip-tee", "--host=10.0.0.1"},
		{"--disable-database", "--ssl-mode=DISABLED"},
		// MariaDB unique-prefix abbreviations
		{"--ho=10.0.0.1"},
		{"--us=root"},
		{"--por=3306"},
		{"--sock=/tmp/x.sock"},
		{"--proto=SOCKET"},
		{"--pass=secret"},
		{"--local=1"},
		{"--login=prod"},
		{"--ssl-m=DISABLED"},
		{"--skip-ss"},
	}
	for _, args := range blocked {
		err := ValidateExtraSQLClientArgs(args)
		if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
			t.Fatalf("ValidateExtraSQLClientArgs(%v): got exit code %d, want ExitRefusal (3) (err=%v)", args, got, err)
		}
	}

	allowed := [][]string{
		{"--table", "-N", "-B"},
		{"--default-character-set=utf8mb4", "--prompt=dbbox> ", "--pager=cat", "--silent", "--skip-column-names"},
		{"-e", "SELECT 1"},
		{"-e", "--host comment\nSELECT 1"},
		{"-eSELECT -p FROM t"},
		{"--execute", "--local-infile comment"},
		{"--", "--host=positional"},
	}
	for _, args := range allowed {
		if err := ValidateExtraSQLClientArgs(args); err != nil {
			t.Fatalf("ValidateExtraSQLClientArgs(%v) unexpectedly rejected benign args: %v", args, err)
		}
	}

	// SQLClientCommand refuses non-loopback host and control characters with ExitRefusal (3).
	h := newTestHarness(t, nil)
	ctx := context.Background()
	res, err := h.mgr.Up(ctx, UpOptions{Name: "sql-sec"})
	if err != nil {
		t.Fatalf("Up sql-sec: %v", err)
	}
	h.sup.mu.Lock()
	badRT := h.sup.states[res.Instance.ID]
	badRT.Host = "10.0.0.5"
	h.sup.states[res.Instance.ID] = badRT
	h.sup.mu.Unlock()

	_, err = h.mgr.SQLClientCommand(ctx, "sql-sec", sandbox.RoleRW)
	if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
		t.Fatalf("expected ExitRefusal (3) for non-loopback host, got %d: %v", got, err)
	}

	h.sup.mu.Lock()
	badRT.Host = "127.0.0.1"
	badRT.Socket = "/tmp/bad\nsock"
	h.sup.states[res.Instance.ID] = badRT
	h.sup.mu.Unlock()
	_, err = h.mgr.SQLClientCommand(ctx, "sql-sec", sandbox.RoleRW)
	if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
		t.Fatalf("expected ExitRefusal (3) for control char in socket path, got %d: %v", got, err)
	}
}

func TestResolveInstanceIDWorksWhileInstanceLockHeld(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	res, err := h.mgr.Up(ctx, UpOptions{Name: "log-box"})
	if err != nil {
		t.Fatalf("Up log-box: %v", err)
	}

	// Corrupt a snapshot metadata file AND hold Tier 2 instance.lock simultaneously.
	corruptSnapDir := h.mgr.Layout.SnapshotDir(res.Instance.ID, "corrupt")
	if err := os.MkdirAll(corruptSnapDir, 0o700); err != nil {
		t.Fatalf("mkdir corruptSnapDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(corruptSnapDir, "snapshot.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write corrupt snapshot.json: %v", err)
	}

	ilock, ok, err := flock.TryAcquire(h.mgr.Layout.InstanceLockPath(res.Instance.ID))
	if err != nil || !ok {
		t.Fatalf("TryAcquire instance.lock: ok=%v err=%v", ok, err)
	}
	defer func() { _ = ilock.Release() }()

	// ResolveInstanceID must NOT block on instance.lock and must NOT read snapshots.
	gotID, err := h.mgr.ResolveInstanceID(ctx, "log-box")
	if err != nil {
		t.Fatalf("ResolveInstanceID failed while instance.lock held: %v", err)
	}
	if gotID != res.Instance.ID {
		t.Fatalf("ResolveInstanceID got %q, want %q", gotID, res.Instance.ID)
	}
}

func TestMinorFixesEvidenceKeepOnErrorSelfCmdAndVerifySpec(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	// --evidence without --from -> ExitUsage (2).
	_, err := h.mgr.Up(ctx, UpOptions{Name: "e1", EvidencePath: "some.evidence.json"})
	if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
		t.Fatalf("expected ExitUsage (2) for --evidence without --from, got %d: %v", got, err)
	}

	// --keep-on-error with --ephemeral -> ExitUsage (2).
	_, err = h.mgr.Up(ctx, UpOptions{Ephemeral: true, KeepOnError: true})
	if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
		t.Fatalf("expected ExitUsage (2) for --keep-on-error with --ephemeral, got %d: %v", got, err)
	}

	// Empty/whitespace SelfCmd element rejected; custom supervise prefix cleanly mapped.
	if _, err := New(sandbox.Options{
		CacheDir: h.mgr.Layout.CacheDir,
		StateDir: h.mgr.Layout.StateDir,
		SelfCmd:  []string{"sandbox", "  "},
	}); sandbox.ExitCode(err) != sandbox.ExitUsage {
		t.Fatalf("expected ExitUsage (2) for whitespace SelfCmd element, got %d: %v", sandbox.ExitCode(err), err)
	}
	mCustom, err := New(sandbox.Options{
		CacheDir: h.mgr.Layout.CacheDir,
		StateDir: h.mgr.Layout.StateDir,
		SelfCmd:  []string{"sandbox", "__supervise"},
	})
	if err != nil {
		t.Fatalf("New with custom SelfCmd: %v", err)
	}
	supConcrete := mCustom.Supervisor.(*supervisor.Manager)
	if len(supConcrete.WatchCmd) != 2 || supConcrete.WatchCmd[0] != "sandbox" || supConcrete.WatchCmd[1] != "__watch" {
		t.Fatalf("expected WatchCmd [sandbox __watch], got %v", supConcrete.WatchCmd)
	}

	// EngineVerifySpec filters strictly to matching spec so unrelated corrupt cache entries do not fail it.
	h.eng.installedItems = []engine.InstalledEngine{
		{Key: "mysql-8.4.13-linux-amd64", Family: "mysql", Version: "8.4.13", OS: "linux", Arch: "amd64", Verified: true},
		{Key: "mariadb-11.8.2-linux-amd64", Family: "mariadb", Version: "11.8.2", OS: "linux", Arch: "amd64", Verified: false},
	}
	verified, err := h.mgr.EngineVerifySpec(ctx, "mysql@8.4")
	if err != nil {
		t.Fatalf("EngineVerifySpec(mysql@8.4) unexpectedly failed due to unrelated corrupt mariadb entry: %v", err)
	}
	if len(verified) != 1 || verified[0].Family != "mysql" {
		t.Fatalf("unexpected EngineVerifySpec result: %+v", verified)
	}
	_, err = h.mgr.EngineVerifySpec(ctx, "mariadb@11.8")
	if got := sandbox.ExitCode(err); got != sandbox.ExitIntegrity {
		t.Fatalf("expected ExitIntegrity (5) for corrupt mariadb@11.8, got %d: %v", got, err)
	}
}
