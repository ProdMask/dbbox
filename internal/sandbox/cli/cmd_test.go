package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/cli"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/loader"
	"github.com/ProdMask/dbbox/internal/sandbox/manager"
	"github.com/ProdMask/dbbox/internal/sandbox/supervisor"
)

const testHelperEnv = "DBBOX_CLI_TEST_HELPER"

func TestMain(m *testing.M) {
	engine.SearchInstalled = false
	cli.ChildTestMain()
	if mode := os.Getenv(testHelperEnv); mode != "" {
		os.Exit(runTestHelper(mode, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// runTestHelper provides a pure-Go cross-platform child process for testing
// exec, run, and sql subcommands without relying on OS shells or real DB binaries.
func runTestHelper(mode string, args []string) int {
	switch mode {
	case "exec-child":
		// Args: <exit-code> [env-out-file]
		exitCode := 0
		if len(args) > 0 {
			if v, err := strconv.Atoi(args[0]); err == nil {
				exitCode = v
			}
		}
		snapshotEnv := map[string]string{}
		for _, kv := range os.Environ() {
			if idx := strings.IndexByte(kv, '='); idx > 0 {
				snapshotEnv[kv[:idx]] = kv[idx+1:]
			}
		}
		raw, _ := json.Marshal(snapshotEnv)
		if len(args) > 1 && args[1] != "" {
			_ = os.WriteFile(args[1], raw, 0o600)
		} else {
			_, _ = os.Stdout.Write(raw)
			_, _ = os.Stdout.Write([]byte("\n"))
		}
		return exitCode

	case "fake-sql-client":
		// Record argv, stdin content, and whether --defaults-file existed while running.
		stdinBytes, _ := io.ReadAll(os.Stdin)
		var defaultsFile string
		for _, a := range args {
			if strings.HasPrefix(a, "--defaults-file=") {
				defaultsFile = strings.TrimPrefix(a, "--defaults-file=")
			}
		}
		_, defStatErr := os.Stat(defaultsFile)
		payload := struct {
			Args               []string `json:"args"`
			Stdin              string   `json:"stdin"`
			DefaultsFile       string   `json:"defaults_file"`
			DefaultsFileExists bool     `json:"defaults_file_exists"`
		}{
			Args:               args,
			Stdin:              string(stdinBytes),
			DefaultsFile:       defaultsFile,
			DefaultsFileExists: defaultsFile != "" && defStatErr == nil,
		}
		raw, _ := json.Marshal(payload)
		_, _ = os.Stdout.Write(raw)
		_, _ = os.Stdout.Write([]byte("\n"))
		for _, a := range args {
			if strings.HasPrefix(a, "--force-exit=") {
				if v, err := strconv.Atoi(strings.TrimPrefix(a, "--force-exit=")); err == nil {
					return v
				}
			}
		}
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown helper mode %q\n", mode)
		return 2
	}
}

// --- Test Harness with Fake EngineManager & Supervisor ---

type fakeEngineManager struct {
	mu           sync.Mutex
	baseDir      string
	clientBin    string
	installed    []engine.InstalledEngine
	installCalls int
	removeCalls  int
	lastPruneTpl bool
}

func (f *fakeEngineManager) Resolve(_ context.Context, spec sandbox.EngineSpec, override string) (engine.ResolvedEngine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ver := spec.Version
	if len(strings.Split(ver, ".")) == 2 {
		ver += ".13"
	}
	bd := f.baseDir
	src := "cache"
	if override != "" {
		bd = override
		src = "override"
	}
	return engine.ResolvedEngine{
		Spec:      sandbox.EngineSpec{Family: spec.Family, Version: ver},
		BaseDir:   bd,
		ServerBin: filepath.Join(bd, "bin", "mysqld"),
		ClientBin: f.clientBin,
		Source:    src,
		CacheKey:  engine.EngineCacheKey(spec.Family, ver, runtime.GOOS, runtime.GOARCH),
	}, nil
}

func (f *fakeEngineManager) Install(_ context.Context, spec sandbox.EngineSpec) (engine.ResolvedEngine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.installCalls++
	ver := spec.Version
	if len(strings.Split(ver, ".")) == 2 {
		ver += ".13"
	}
	key := engine.EngineCacheKey(spec.Family, ver, runtime.GOOS, runtime.GOARCH)
	resolved := engine.ResolvedEngine{
		Spec:      sandbox.EngineSpec{Family: spec.Family, Version: ver},
		BaseDir:   f.baseDir,
		ServerBin: filepath.Join(f.baseDir, "bin", "mysqld"),
		ClientBin: f.clientBin,
		Source:    "cache",
		CacheKey:  key,
	}
	if slices.ContainsFunc(f.installed, func(e engine.InstalledEngine) bool { return e.Key == key }) {
		return resolved, nil
	}
	resolved.Source = "downloaded"
	item := engine.InstalledEngine{
		Key:        key,
		Family:     spec.Family,
		Version:    ver,
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		BaseDir:    f.baseDir,
		Verified:   true,
		VerifiedAt: time.Now().UTC(),
	}
	f.installed = append(f.installed, item)
	return resolved, nil
}

func (f *fakeEngineManager) ListInstalled() ([]engine.InstalledEngine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]engine.InstalledEngine(nil), f.installed...), nil
}

func (f *fakeEngineManager) VerifyCached(context.Context) ([]engine.InstalledEngine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]engine.InstalledEngine(nil), f.installed...)
	for _, it := range out {
		if !it.Verified {
			return out, sandbox.NewExitError(
				sandbox.ExitIntegrity,
				fmt.Sprintf("cached engine %s failed verification", it.Key),
				nil,
			)
		}
	}
	return out, nil
}

func (f *fakeEngineManager) RemoveCached(_ context.Context, _ sandbox.EngineSpec, pruneTemplates bool) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removeCalls++
	f.lastPruneTpl = pruneTemplates
	var removed []string
	for _, e := range f.installed {
		removed = append(removed, e.Family+"@"+e.Version)
	}
	f.installed = nil
	return removed, nil
}

type fakeSupervisor struct {
	mu               sync.Mutex
	layout           sandbox.Layout
	nextPort         int
	states           map[string]sandbox.RuntimeState
	ephemeralIDs     []string
	supLoopCalls     int
	supLoopInstID    string
	supLoopPort      int
	watchLoopCalls   int
	watchLoopInstID  string
	watchLoopPort    int
	startErr         error
	ephemeralErr     error // after onReady
	ephemeralStarted chan string
}

func newFakeSupervisor(layout sandbox.Layout) *fakeSupervisor {
	return &fakeSupervisor{
		layout:   layout,
		nextPort: 23101,
		states:   make(map[string]sandbox.RuntimeState),
	}
}

func (f *fakeSupervisor) StartDetached(_ context.Context, inst sandbox.Instance, preferredPort int) (sandbox.RuntimeState, error) {
	// Ensure Tier 2 instance.lock is released before StartDetached.
	lock, ok, err := flock.TryAcquire(f.layout.InstanceLockPath(inst.ID))
	if err != nil {
		return sandbox.RuntimeState{}, err
	}
	if !ok {
		return sandbox.RuntimeState{}, errors.New("instance.lock held during StartDetached")
	}
	_ = lock.Release()

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.startErr != nil {
		return sandbox.RuntimeState{}, f.startErr
	}
	p := preferredPort
	if p <= 0 {
		p = f.nextPort
		f.nextPort++
	}
	rt := sandbox.RuntimeState{
		SchemaVersion: sandbox.StateSchemaVersion,
		State:         sandbox.StateRunning,
		Host:          "127.0.0.1",
		Port:          p,
		DBPID:         42000 + p%1000,
		SupervisorPID: 41000 + p%1000,
		DataDir:       f.layout.DataDir(inst.ID),
		StartedAt:     time.Now().UTC(),
	}
	f.states[inst.ID] = rt
	_ = sandbox.WriteRuntimeState(f.layout.RuntimeJSONPath(inst.ID), rt)
	if cur, rerr := sandbox.ReadInstance(f.layout.InstanceJSONPath(inst.ID)); rerr == nil {
		cur.LastPort = p
		cur.Bootstrapped = true
		_ = sandbox.WriteInstance(f.layout.InstanceJSONPath(inst.ID), cur)
	}
	return rt, nil
}

func (f *fakeSupervisor) RunEphemeral(_ context.Context, inst sandbox.Instance, onReady func(sandbox.RuntimeState) error) error {
	f.mu.Lock()
	if f.startErr != nil {
		err := f.startErr
		f.mu.Unlock()
		return err
	}
	p := inst.PinnedPort
	if p <= 0 {
		p = f.nextPort
		f.nextPort++
	}
	f.ephemeralIDs = append(f.ephemeralIDs, inst.ID)
	rt := sandbox.RuntimeState{
		SchemaVersion: sandbox.StateSchemaVersion,
		State:         sandbox.StateRunning,
		Host:          "127.0.0.1",
		Port:          p,
		DBPID:         43000 + p%1000,
		SupervisorPID: os.Getpid(),
		DataDir:       f.layout.DataDir(inst.ID),
		StartedAt:     time.Now().UTC(),
	}
	f.states[inst.ID] = rt
	ch := f.ephemeralStarted
	f.mu.Unlock()

	if ch != nil {
		select {
		case ch <- inst.ID:
		default:
		}
	}

	var readyErr error
	if onReady != nil {
		readyErr = onReady(rt)
	}

	f.mu.Lock()
	rt.State = sandbox.StateStopped
	rt.StoppedAt = time.Now().UTC()
	f.states[inst.ID] = rt
	f.mu.Unlock()
	if readyErr == nil {
		return f.ephemeralErr
	}
	return readyErr
}

func (f *fakeSupervisor) Stop(_ context.Context, inst sandbox.Instance, _ supervisor.StopOpts) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	rt := f.states[inst.ID]
	rt.SchemaVersion = sandbox.StateSchemaVersion
	rt.State = sandbox.StateStopped
	rt.DBPID = 0
	rt.SupervisorPID = 0
	rt.StoppedAt = time.Now().UTC()
	f.states[inst.ID] = rt
	_ = sandbox.WriteRuntimeState(f.layout.RuntimeJSONPath(inst.ID), rt)
	return nil
}

func (f *fakeSupervisor) Status(_ context.Context, inst sandbox.Instance) (sandbox.RuntimeState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if rt, ok := f.states[inst.ID]; ok {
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

func (f *fakeSupervisor) ReleasePort(_ context.Context, _ int, _ string) error { return nil }

func (f *fakeSupervisor) RunSupervisorLoop(_ context.Context, instanceID string, preferredPort int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.supLoopCalls++
	f.supLoopInstID = instanceID
	f.supLoopPort = preferredPort
	return nil
}

func (f *fakeSupervisor) RunWatchdogLoop(_ context.Context, instanceID string, preferredPort int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.watchLoopCalls++
	f.watchLoopInstID = instanceID
	f.watchLoopPort = preferredPort
	return nil
}

type cliHarness struct {
	t        *testing.T
	rootDir  string
	projDir  string
	tplDir   string
	layout   sandbox.Layout
	engMgr   *fakeEngineManager
	sup      *fakeSupervisor
	mgr      *manager.Manager
	loadGate sandbox.LoadGate
	envMap   map[string]string
	appName  string
	fakeNow  time.Time
}

func newCLIHarness(t *testing.T) *cliHarness {
	t.Helper()
	root := t.TempDir()
	cacheDir := filepath.Join(root, "cache")
	stateDir := filepath.Join(root, "state")
	runtimeDir := filepath.Join(root, "run")
	projDir := filepath.Join(root, "myproject")
	tplDir := filepath.Join(root, "golden-data")
	fakeEngDir := filepath.Join(root, "fake-engine")

	for _, d := range []string{cacheDir, stateDir, runtimeDir, projDir, tplDir, filepath.Join(fakeEngDir, "bin")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	// Seed realistic InnoDB header file so snapshot saves/restores exercise real CoW/manifest logic.
	if err := os.WriteFile(filepath.Join(tplDir, "ibdata1"), bytes.Repeat([]byte("INNODB-TEST-PAGE"), 64), 0o600); err != nil {
		t.Fatalf("seed template ibdata1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tplDir, "app_table.ibd"), []byte("table-rows-v1"), 0o600); err != nil {
		t.Fatalf("seed template table: %v", err)
	}

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	opts := sandbox.Options{
		CacheDir:   cacheDir,
		StateDir:   stateDir,
		RuntimeDir: runtimeDir,
		SelfCmd:    []string{"__supervise"},
	}
	layout, err := sandbox.ResolveLayout(opts)
	if err != nil {
		t.Fatalf("ResolveLayout: %v", err)
	}

	h := &cliHarness{
		t:       t,
		rootDir: root,
		projDir: projDir,
		tplDir:  tplDir,
		layout:  layout,
		engMgr: &fakeEngineManager{
			baseDir:   fakeEngDir,
			clientBin: selfExe,
		},
		sup:     newFakeSupervisor(layout),
		envMap:  map[string]string{},
		appName: "dbbox",
		fakeNow: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
	}

	h.rebuildManager()
	return h
}

func (h *cliHarness) rebuildManager() {
	h.t.Helper()
	opts := sandbox.Options{
		CacheDir:   h.layout.CacheDir,
		StateDir:   h.layout.StateDir,
		RuntimeDir: h.layout.RuntimeDir,
		SelfCmd:    []string{"__supervise"},
		LoadGate:   h.loadGate,
	}
	mgr, err := manager.New(opts)
	if err != nil {
		h.t.Fatalf("manager.New: %v", err)
	}
	mgr.EngineManager = h.engMgr
	mgr.Supervisor = h.sup
	mgr.Loader = loader.New(h.loadGate)
	mgr.Now = func() time.Time { return h.fakeNow }
	mgr.EnsureTemplate = func(_ context.Context, _ sandbox.Layout, _ engine.Driver, _ string, _ sandbox.EngineSpec, _ engine.TemplateConfig) (string, error) {
		return h.tplDir, nil
	}
	h.mgr = mgr
}

func (h *cliHarness) run(ctx context.Context, args ...string) (int, string, string) {
	return h.runWithStdin(ctx, nil, args...)
}

func (h *cliHarness) runWithStdin(ctx context.Context, stdin io.Reader, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	cfg := cli.Config{
		Command: h.appName,
		Version: "1.2.3-test",
		SandboxOptions: sandbox.Options{
			CacheDir:   h.layout.CacheDir,
			StateDir:   h.layout.StateDir,
			RuntimeDir: h.layout.RuntimeDir,
			SelfCmd:    []string{"__supervise"},
			LoadGate:   h.loadGate,
		},
		ManagerFactory: func(_ sandbox.Options) (*manager.Manager, error) {
			return h.mgr, nil
		},
		Stdin:  stdin,
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(k string) string { return h.envMap[k] },
		Getwd:  func() (string, error) { return h.projDir, nil },
	}
	code := cli.Run(ctx, args, cfg)
	return code, stdout.String(), stderr.String()
}

// --- Test 1: up --json Schema v1 + Zero Password Leakage + Ephemeral Foreground ---

func TestCLI_UpJSONSchemaV1AndNoPasswordLeakage(t *testing.T) {
	h := newCLIHarness(t)

	code, stdout, stderr := h.run(context.Background(), "up", "--name", "shop", "--engine", "mysql@8.4", "--db", "shop_db", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("up --json exit=%d want 0; stderr=%s", code, stderr)
	}

	var top map[string]any
	if err := json.Unmarshal([]byte(stdout), &top); err != nil {
		t.Fatalf("invalid JSON output: %v\nraw=%s", err, stdout)
	}
	if v, ok := top["schema_version"].(float64); !ok || int(v) != 1 {
		t.Fatalf("schema_version=%v want 1", top["schema_version"])
	}
	instMap, ok := top["sandbox"].(map[string]any)
	if !ok {
		t.Fatalf("sandbox field missing or not object: %v", top["sandbox"])
	}

	requiredKeys := []string{
		"name", "id", "engine", "version", "state", "host", "port", "socket",
		"database", "pid", "supervisor_pid", "data_dir", "provenance", "copy_method",
		"dsn_redacted", "dsn_ro_redacted", "credentials_file", "created_at",
	}
	for _, k := range requiredKeys {
		if _, present := instMap[k]; !present {
			t.Errorf("up --json missing required schema v1 field %q; got keys=%v", k, instMap)
		}
	}
	if instMap["name"] != "shop" || instMap["engine"] != "mysql" || instMap["database"] != "shop_db" || instMap["state"] != "running" {
		t.Errorf("unexpected instance fields: %+v", instMap)
	}
	if _, leaked := instMap["owner_id"]; leaked {
		t.Errorf("owner_id must never be emitted in up --json")
	}

	id := instMap["id"].(string)
	creds, err := sandbox.ReadCredentials(h.layout.CredentialsPath(id))
	if err != nil {
		t.Fatalf("ReadCredentials: %v", err)
	}
	inst, err := sandbox.ReadInstance(h.layout.InstanceJSONPath(id))
	if err != nil {
		t.Fatalf("ReadInstance: %v", err)
	}

	for _, secret := range []string{creds.AdminPassword, creds.RWPassword, creds.ROPassword, inst.OwnerID} {
		if secret == "" {
			t.Fatalf("expected non-empty secret on disk")
		}
		if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
			t.Fatalf("secret leaked in up --json output!")
		}
	}

	// Verify human output on attach also NEVER leaks passwords or owner_id.
	code, hOut, hErr := h.run(context.Background(), "up", "--name", "shop")
	if code != sandbox.ExitOK {
		t.Fatalf("up attach exit=%d want 0; stderr=%s", code, hErr)
	}
	if !strings.Contains(hOut, "DSN (rw):") || !strings.Contains(hOut, "Credentials:") {
		t.Errorf("expected redacted DSN and credentials hint in human up output, got:\n%s", hOut)
	}
	for _, secret := range []string{creds.AdminPassword, creds.RWPassword, creds.ROPassword, inst.OwnerID} {
		if strings.Contains(hOut, secret) || strings.Contains(hErr, secret) {
			t.Fatalf("secret leaked in human up output!")
		}
	}
}

func TestCLI_UpEphemeralForegroundBlocksUntilCancelAndCleansUp(t *testing.T) {
	h := newCLIHarness(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Wrap stdout with a writer that cancels ctx as soon as the JSON ready block is emitted.
	var stdout, stderr bytes.Buffer
	var mu sync.Mutex
	signalWriter := writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		n, err := stdout.Write(p)
		ready := bytes.Contains(stdout.Bytes(), []byte(`"schema_version"`)) && bytes.Contains(stdout.Bytes(), []byte(`"created_at"`))
		mu.Unlock()
		if ready {
			cancel()
		}
		return n, err
	})

	cfg := cli.Config{
		Command: "dbbox",
		Version: "1.2.3-test",
		ManagerFactory: func(_ sandbox.Options) (*manager.Manager, error) {
			return h.mgr, nil
		},
		Stdout: signalWriter,
		Stderr: &stderr,
		Getwd:  func() (string, error) { return h.projDir, nil },
	}

	code := cli.Run(ctx, []string{"up", "--ephemeral", "--json"}, cfg)
	if code != sandbox.ExitOK {
		t.Fatalf("up --ephemeral exit=%d want 0; stderr=%s", code, stderr.String())
	}

	var parsed struct {
		SchemaVersion int `json:"schema_version"`
		Instance      struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"sandbox"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("decode ephemeral JSON: %v\nraw=%s", err, stdout.String())
	}
	if parsed.SchemaVersion != 1 || parsed.Instance.ID == "" || parsed.Instance.State != "running" {
		t.Fatalf("unexpected ephemeral payload: %+v", parsed)
	}
	// Ephemeral instance directory MUST be completely deleted after cancellation.
	if _, err := os.Stat(h.layout.InstanceDir(parsed.Instance.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ephemeral instance dir %s to be deleted after exit, stat err=%v", parsed.Instance.ID, err)
	}
}

// followedLog is the output of a command that still runs.
type followedLog struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *followedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *followedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

// waitFor returns when text is there, or after half a minute.
func (l *followedLog) waitFor(text string) {
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end) && !strings.Contains(l.String(), text); {
		time.Sleep(10 * time.Millisecond)
	}
}

type writerFunc func(p []byte) (int, error)

func (fn writerFunc) Write(p []byte) (int, error) { return fn(p) }

// --- Test 2: Flag Conflict & Usage Validation (ExitUsage = 2) ---

func TestCLI_FlagConflictsAndUsageValidation(t *testing.T) {
	h := newCLIHarness(t)

	cases := []struct {
		name string
		args []string
	}{
		{"ephemeral+ttl", []string{"up", "--ephemeral", "--ttl", "10m"}},
		{"ephemeral+idle-ttl", []string{"up", "--ephemeral", "--idle-ttl", "5m"}},
		{"down-name-and-all", []string{"down", "shop", "--all"}},
		{"down-all-and-name", []string{"down", "--all", "shop"}},
		{"logs-server-and-load", []string{"logs", "shop", "--server", "--load"}},
		{"logs-server-and-supervisor", []string{"logs", "shop", "--server", "--supervisor"}},
		{"logs-supervisor-and-load", []string{"logs", "shop", "--supervisor", "--load"}},
		{"unknown-command", []string{"not-a-real-cmd"}},
		{"exec-missing-dashdash", []string{"exec", "shop"}},
		{"exec-empty-cmd", []string{"exec", "shop", "--"}},
		{"run-missing-dashdash", []string{"run", "--engine", "mysql@8.4"}},
		{"run-empty-cmd", []string{"run", "--engine", "mysql@8.4", "--"}},
		{"invalid-lctn-nonint", []string{"up", "--lower-case-table-names", "abc"}},
		{"prune-negative-older-than", []string{"prune", "--older-than", "-1h"}},
		{"snap-unknown-subcmd", []string{"snap", "bogus"}},
		{"engine-unknown-subcmd", []string{"engine", "bogus"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := h.run(context.Background(), tc.args...)
			if ownCode(code, stderr) != sandbox.ExitUsage {
				t.Fatalf("args=%v: exit=%d want ExitUsage (%d); stderr=%s", tc.args, code, sandbox.ExitUsage, stderr)
			}
			if strings.TrimSpace(stderr) == "" {
				t.Fatalf("args=%v: expected diagnostic error on stderr", tc.args)
			}
		})
	}
}

// --- Test 3: dsn Redaction vs --with-password Across All Formats ---

func TestCLI_DSNRedactionAndWithPasswordFormats(t *testing.T) {
	h := newCLIHarness(t)

	code, stdout, stderr := h.run(context.Background(), "up", "--name", "shop", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("up failed: exit=%d stderr=%s", code, stderr)
	}
	var upOut struct {
		Instance struct {
			ID string `json:"id"`
		} `json:"sandbox"`
	}
	if err := json.Unmarshal([]byte(stdout), &upOut); err != nil {
		t.Fatalf("decode up json: %v", err)
	}
	creds, err := sandbox.ReadCredentials(h.layout.CredentialsPath(upOut.Instance.ID))
	if err != nil {
		t.Fatalf("ReadCredentials: %v", err)
	}

	formats := []string{"uri", "go", "jdbc", "env", "shell", "json"}
	for _, format := range formats {
		t.Run("redacted/"+format, func(t *testing.T) {
			c, out, errOut := h.run(context.Background(), "dsn", "shop", "--role", "rw", "--format", format)
			if c != sandbox.ExitOK {
				t.Fatalf("dsn redacted (%s) exit=%d stderr=%s", format, c, errOut)
			}
			if strings.Contains(out, creds.RWPassword) {
				t.Fatalf("dsn redacted (%s) leaked password in stdout: %s", format, out)
			}
			if !strings.Contains(errOut, "credentials.json") || !strings.Contains(errOut, "--with-password") {
				t.Fatalf("dsn redacted (%s) missing stderr hint; stderr=%q", format, errOut)
			}
			if format == "json" {
				var obj map[string]any
				if err := json.Unmarshal([]byte(out), &obj); err != nil {
					t.Fatalf("dsn --format json invalid JSON: %v", err)
				}
				if _, hasPwd := obj["password"]; hasPwd {
					t.Fatalf("redacted dsn json must omit password field: %+v", obj)
				}
			}
		})

		t.Run("with-password/"+format, func(t *testing.T) {
			c, out, errOut := h.run(context.Background(), "dsn", "shop", "--role", "rw", "--format", format, "--with-password")
			if c != sandbox.ExitOK {
				t.Fatalf("dsn --with-password (%s) exit=%d stderr=%s", format, c, errOut)
			}
			if !strings.Contains(out, creds.RWPassword) {
				t.Fatalf("dsn --with-password (%s) missing password in stdout: %s", format, out)
			}
			if strings.TrimSpace(errOut) != "" {
				t.Fatalf("dsn --with-password (%s) expected empty stderr, got %q", format, errOut)
			}
		})
	}

	// Also verify --role ro uses dbbox_ro password.
	c, roOut, _ := h.run(context.Background(), "dsn", "shop", "--role", "ro", "--with-password")
	if c != sandbox.ExitOK || !strings.Contains(roOut, "dbbox_ro:"+creds.ROPassword) {
		t.Fatalf("dsn --role ro --with-password unexpected: exit=%d out=%q", c, roOut)
	}
}

// --- Test 4: exec Env Injection & Exit Code Propagation ---

func TestCLI_ExecEnvInjectionAndExitPropagation(t *testing.T) {
	h := newCLIHarness(t)
	code, stdout, stderr := h.run(context.Background(), "up", "--name", "shop", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("up failed: exit=%d stderr=%s", code, stderr)
	}
	var upOut struct {
		Instance struct {
			ID   string `json:"id"`
			Port int    `json:"port"`
		} `json:"sandbox"`
	}
	_ = json.Unmarshal([]byte(stdout), &upOut)
	creds, err := sandbox.ReadCredentials(h.layout.CredentialsPath(upOut.Instance.ID))
	if err != nil {
		t.Fatalf("ReadCredentials: %v", err)
	}

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv(testHelperEnv, "exec-child")

	// What the shell already has must not reach the child: its database would be
	// used instead of the sandbox.
	t.Setenv("DATABASE_URL", "mysql://root:x@db.prod.example/shop")
	t.Setenv("MYSQL_DATABASE", "shop")
	t.Setenv("MYSQL_HOST", "db.prod.example")
	t.Setenv("MARIADB_USER", "root")
	t.Setenv("UNRELATED", "kept")

	envFile1 := filepath.Join(t.TempDir(), "env1.json")
	code, _, stderr = h.run(context.Background(), "exec", "shop", "--", selfExe, "17", envFile1)
	if code != 17 {
		t.Fatalf("exec exit=%d want 17; stderr=%s", code, stderr)
	}
	env1 := readEnvJSON(t, envFile1)
	if env1["MYSQL_PWD"] != creds.RWPassword {
		t.Errorf("MYSQL_PWD=%q want %q", env1["MYSQL_PWD"], creds.RWPassword)
	}
	if !strings.Contains(env1["DBBOX_DSN"], creds.RWPassword) {
		t.Errorf("DBBOX_DSN missing password: %q", env1["DBBOX_DSN"])
	}
	if env1["DATABASE_URL"] != env1["DBBOX_DSN"] || env1["MYSQL_HOST"] != "127.0.0.1" || env1["UNRELATED"] != "kept" {
		t.Errorf("DATABASE_URL=%q MYSQL_HOST=%q UNRELATED=%q", env1["DATABASE_URL"], env1["MYSQL_HOST"], env1["UNRELATED"])
	}
	for _, key := range []string{"MYSQL_DATABASE", "MARIADB_USER"} {
		if v, exists := env1[key]; exists {
			t.Errorf("inherited %s=%q reached the child", key, v)
		}
	}
}

func TestCLI_SQLClientFileAndCleanup(t *testing.T) {
	h := newCLIHarness(t)
	code, _, stderr := h.run(context.Background(), "up", "--name", "shop")
	if code != sandbox.ExitOK {
		t.Fatalf("up failed: exit=%d stderr=%s", code, stderr)
	}

	sqlFile := filepath.Join(t.TempDir(), "query.sql")
	if err := os.WriteFile(sqlFile, []byte("SELECT 42;\n"), 0o600); err != nil {
		t.Fatalf("write sql file: %v", err)
	}

	t.Setenv(testHelperEnv, "fake-sql-client")
	code, stdout, stderr := h.run(context.Background(), "sql", "shop", "--role", "ro", "--file", sqlFile, "--", "--table", "--force-exit=5")
	if code != 5 {
		t.Fatalf("sql exit=%d want 5; stderr=%s", code, stderr)
	}

	var clientReport struct {
		Args               []string `json:"args"`
		Stdin              string   `json:"stdin"`
		DefaultsFile       string   `json:"defaults_file"`
		DefaultsFileExists bool     `json:"defaults_file_exists"`
	}
	if err := json.Unmarshal([]byte(stdout), &clientReport); err != nil {
		t.Fatalf("decode fake client output: %v\nraw=%s", err, stdout)
	}
	if clientReport.Stdin != "SELECT 42;\n" {
		t.Errorf("sql --file stdin=%q want %q", clientReport.Stdin, "SELECT 42;\n")
	}
	if !clientReport.DefaultsFileExists {
		t.Errorf("expected --defaults-file to exist during client execution")
	}
	if len(clientReport.Args) == 0 || !strings.HasPrefix(clientReport.Args[0], "--defaults-file=") {
		t.Errorf("expected --defaults-file as argv[1], got %v", clientReport.Args)
	}
	if _, err := os.Stat(clientReport.DefaultsFile); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected spec.Cleanup() to delete %q, stat err=%v", clientReport.DefaultsFile, err)
	}
}

// --- Test 5: run --sandbox-status-file (Setup Failure vs Child Exit Code) ---

func TestCLI_RunStatusFileSetupRefusalAndChildExit(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	_ = os.Unsetenv("DATABASE_URL")

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv(testHelperEnv, "exec-child")

	t.Run("CaseA_SetupRefusalExit3", func(t *testing.T) {
		h := newCLIHarness(t)
		h.loadGate = func(_ context.Context, _ string, _ sandbox.GateOptions) (sandbox.GateResult, error) {
			return sandbox.GateResult{}, sandbox.NewExitErrorWithHint(
				sandbox.ExitRefusal,
				"dump contains unmasked high-severity PII",
				"pass --allow-unmasked or supply verified --evidence",
				nil,
			)
		}
		h.rebuildManager()

		dumpPath := filepath.Join(t.TempDir(), "raw.sql")
		if err := os.WriteFile(dumpPath, []byte("SELECT 1;\n"), 0o600); err != nil {
			t.Fatalf("write dump: %v", err)
		}
		statusPath := filepath.Join(t.TempDir(), "status-refusal.json")

		code, _, stderr := h.run(context.Background(),
			"run", "--from", dumpPath, "--sandbox-status-file", statusPath, "--", selfExe, "0")
		if ownCode(code, stderr) != sandbox.ExitRefusal {
			t.Fatalf("run refusal exit=%d want %d; stderr=%s", code, sandbox.ExitRefusal, stderr)
		}
		if !strings.Contains(stderr, "dbbox: setup failed (code 3)") {
			t.Fatalf("expected setup failed (code 3) sentinel on stderr, got: %q", stderr)
		}

		raw, err := os.ReadFile(statusPath)
		if err != nil {
			t.Fatalf("read status file: %v", err)
		}
		var st struct {
			SandboxExit int  `json:"sandbox_exit"`
			CmdStarted  bool `json:"cmd_started"`
			CmdExit     int  `json:"cmd_exit"`
		}
		if err := json.Unmarshal(raw, &st); err != nil {
			t.Fatalf("decode status file: %v\nraw=%s", err, string(raw))
		}
		if st.SandboxExit != 3 || st.CmdStarted != false || st.CmdExit != 0 {
			t.Fatalf("unexpected refusal status file: %+v", st)
		}
	})

	t.Run("CaseB_SetupSucceedsChildExits7AndCleansUp", func(t *testing.T) {
		h := newCLIHarness(t)
		statusPath := filepath.Join(t.TempDir(), "status-child7.json")
		envPath := filepath.Join(t.TempDir(), "run-env.json")

		code, _, stderr := h.run(context.Background(),
			"run", "--engine", "mysql@8.4", "--sandbox-status-file", statusPath, "--", selfExe, "7", envPath)
		if code != 7 {
			t.Fatalf("run child exit=%d want 7; stderr=%s", code, stderr)
		}

		raw, err := os.ReadFile(statusPath)
		if err != nil {
			t.Fatalf("read status file: %v", err)
		}
		var st struct {
			SandboxExit int  `json:"sandbox_exit"`
			CmdStarted  bool `json:"cmd_started"`
			CmdExit     int  `json:"cmd_exit"`
		}
		if err := json.Unmarshal(raw, &st); err != nil {
			t.Fatalf("decode status file: %v\nraw=%s", err, string(raw))
		}
		if st.SandboxExit != 0 || !st.CmdStarted || st.CmdExit != 7 {
			t.Fatalf("unexpected child-7 status file: %+v", st)
		}

		env := readEnvJSON(t, envPath)
		if env["DBBOX_DSN"] == "" || env["MYSQL_PWD"] == "" || env["DATABASE_URL"] == "" {
			t.Errorf("expected full sandbox env vars in run child, got: %+v", env)
		}

		if len(h.sup.ephemeralIDs) != 1 {
			t.Fatalf("expected 1 ephemeral instance created, got %d", len(h.sup.ephemeralIDs))
		}
		ephDir := h.layout.InstanceDir(h.sup.ephemeralIDs[0])
		if _, err := os.Stat(ephDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected ephemeral dir %q to be deleted after run, stat err=%v", ephDir, err)
		}
	})
}

// --- Test 6: Full Subcommand Tree (down, ls, inspect, rm, prune, snap, engine, logs, version, sandbox alias, hidden loops) ---

func TestCLI_FullSubcommandWorkflow(t *testing.T) {
	h := newCLIHarness(t)

	// 1. sandbox prefix alias dispatch + custom Command.
	code, stdout, stderr := h.run(context.Background(), "up", "--name", "shop", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("sandbox up exit=%d stderr=%s", code, stderr)
	}
	var upOut struct {
		Instance struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"sandbox"`
	}
	if err := json.Unmarshal([]byte(stdout), &upOut); err != nil {
		t.Fatalf("decode sandbox up json: %v", err)
	}
	instID := upOut.Instance.ID

	// 2. ls --json
	code, stdout, stderr = h.run(context.Background(), "ls", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("ls --json exit=%d stderr=%s", code, stderr)
	}
	var lsOut struct {
		SchemaVersion int `json:"schema_version"`
		Instances     []struct {
			Name  string `json:"name"`
			State string `json:"state"`
		} `json:"sandboxes"`
	}
	if err := json.Unmarshal([]byte(stdout), &lsOut); err != nil {
		t.Fatalf("decode ls json: %v", err)
	}
	if lsOut.SchemaVersion != 1 || len(lsOut.Instances) != 1 || lsOut.Instances[0].Name != "shop" || lsOut.Instances[0].State != "running" {
		t.Fatalf("unexpected ls output: %+v", lsOut)
	}

	// 3. snap save / ls / restore / rm
	code, stdout, stderr = h.run(context.Background(), "snap", "save", "shop", "seeded", "--note", "clean state", "--full-checksums", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("snap save exit=%d stderr=%s", code, stderr)
	}
	var snapSaveOut struct {
		SchemaVersion int              `json:"schema_version"`
		Snapshot      manager.Snapshot `json:"snapshot"`
		WasRunning    bool             `json:"was_running"`
		Restarted     bool             `json:"restarted"`
	}
	if err := json.Unmarshal([]byte(stdout), &snapSaveOut); err != nil {
		t.Fatalf("decode snap save json: %v", err)
	}
	if snapSaveOut.Snapshot.Name != "seeded" || !snapSaveOut.Snapshot.FullChecksums || !snapSaveOut.Restarted {
		t.Fatalf("unexpected snap save output: %+v", snapSaveOut)
	}

	code, stdout, stderr = h.run(context.Background(), "snap", "ls", "shop", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("snap ls exit=%d stderr=%s", code, stderr)
	}
	var snapLsOut struct {
		Snapshots []manager.Snapshot `json:"snapshots"`
	}
	if err := json.Unmarshal([]byte(stdout), &snapLsOut); err != nil || len(snapLsOut.Snapshots) != 1 || snapLsOut.Snapshots[0].Name != "seeded" {
		t.Fatalf("unexpected snap ls json: err=%v out=%s", err, stdout)
	}

	// Mutate live data then restore snapshot and confirm restored contents.
	liveTable := filepath.Join(h.layout.DataDir(instID), "app_table.ibd")
	if err := os.WriteFile(liveTable, []byte("mutated-v2"), 0o600); err != nil {
		t.Fatalf("mutate live table: %v", err)
	}
	code, _, stderr = h.run(context.Background(), "snap", "restore", "shop", "seeded", "--verify", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("snap restore exit=%d stderr=%s", code, stderr)
	}
	restoredBytes, err := os.ReadFile(liveTable)
	if err != nil || string(restoredBytes) != "table-rows-v1" {
		t.Fatalf("expected restored table content 'table-rows-v1', got %q (err=%v)", string(restoredBytes), err)
	}

	// 4. inspect --json (must not leak owner_id or passwords, must include snapshot)
	code, stdout, stderr = h.run(context.Background(), "inspect", "shop", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("inspect --json exit=%d stderr=%s", code, stderr)
	}
	if strings.Contains(stdout, `"owner_id"`) {
		t.Fatalf("inspect --json must not expose owner_id: %s", stdout)
	}
	var inspOut struct {
		SchemaVersion int `json:"schema_version"`
		Instance      struct {
			Name           string `json:"name"`
			ActiveSnapshot string `json:"active_snapshot"`
		} `json:"sandbox"`
		Snapshots []manager.Snapshot `json:"snapshots"`
	}
	if err := json.Unmarshal([]byte(stdout), &inspOut); err != nil {
		t.Fatalf("decode inspect json: %v", err)
	}
	if inspOut.Instance.Name != "shop" || inspOut.Instance.ActiveSnapshot != "seeded" || len(inspOut.Snapshots) != 1 {
		t.Fatalf("unexpected inspect output: %+v", inspOut)
	}

	code, _, stderr = h.run(context.Background(), "snap", "rm", "shop", "seeded", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("snap rm exit=%d stderr=%s", code, stderr)
	}

	// 5. logs --tail and --follow + symlink refusal
	errLog := h.layout.ErrorLogPath(instID)
	if err := os.WriteFile(errLog, []byte("line1\nline2\nline3\nline4\nline5\n"), 0o600); err != nil {
		t.Fatalf("write error.log: %v", err)
	}
	code, stdout, stderr = h.run(context.Background(), "logs", "shop", "--tail", "2")
	if code != sandbox.ExitOK {
		t.Fatalf("logs --tail 2 exit=%d stderr=%s", code, stderr)
	}
	if stdout != "line4\nline5\n" {
		t.Fatalf("logs --tail 2 got %q want %q", stdout, "line4\nline5\n")
	}

	// Test --follow receives newly appended lines and stops cleanly on ctx.Done().
	followCtx, followCancel := context.WithCancel(context.Background())
	var followOut followedLog
	var followErr bytes.Buffer
	followDone := make(chan int, 1)
	go func() {
		cfg := cli.Config{
			Command:        "dbbox",
			ManagerFactory: func(_ sandbox.Options) (*manager.Manager, error) { return h.mgr, nil },
			Stdout:         &followOut,
			Stderr:         &followErr,
			Getwd:          func() (string, error) { return h.projDir, nil },
		}
		followDone <- cli.Run(followCtx, []string{"logs", "shop", "--tail", "1", "--follow"}, cfg)
	}()
	followOut.waitFor("line5\n")
	f, err := os.OpenFile(errLog, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open error.log for append: %v", err)
	}
	_, _ = f.WriteString("line6-live\n")
	_ = f.Close()
	followOut.waitFor("line6-live\n")
	followCancel()
	if fCode := <-followDone; fCode != sandbox.ExitOK {
		t.Fatalf("logs --follow exit=%d stderr=%s", fCode, followErr.String())
	}
	if !strings.Contains(followOut.String(), "line5\n") || !strings.Contains(followOut.String(), "line6-live\n") {
		t.Fatalf("logs --follow expected tail+appended line, got %q", followOut.String())
	}

	// Test symlink refusal on logs (best-effort on Windows if unprivileged symlink creation isn't enabled).
	symTarget := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(symTarget, []byte("top-secret\n"), 0o600)
	supLog := h.layout.SupervisorLogPath(instID)
	if err := os.Symlink(symTarget, supLog); err == nil {
		code, stdout, stderr = h.run(context.Background(), "logs", "shop", "--supervisor")
		if code != sandbox.ExitRefusal {
			t.Fatalf("logs symlink expected ExitRefusal (3), got %d; stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout, "top-secret") {
			t.Fatalf("logs followed symlink and leaked target content!")
		}
	}

	// 6. down (flags after positional name) + rm + prune --dry-run
	code, stdout, stderr = h.run(context.Background(), "down", "shop", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("down shop --json exit=%d stderr=%s", code, stderr)
	}
	var downOut struct {
		Stopped []string `json:"stopped"`
		Removed []string `json:"removed"`
	}
	if err := json.Unmarshal([]byte(stdout), &downOut); err != nil || len(downOut.Stopped) != 1 || downOut.Stopped[0] != "shop" {
		t.Fatalf("unexpected down json: err=%v out=%s", err, stdout)
	}

	// Inject a dangling name and verify prune --older-than 7d --dry-run --json detects it without removing.
	reg, err := sandbox.ReadNamesRegistry(h.layout.NamesPath())
	if err != nil {
		t.Fatalf("ReadNamesRegistry: %v", err)
	}
	reg.Names["ghost"] = "zzzz2222"
	if err := sandbox.WriteNamesRegistry(h.layout.NamesPath(), reg); err != nil {
		t.Fatalf("WriteNamesRegistry: %v", err)
	}

	code, stdout, stderr = h.run(context.Background(), "prune", "--older-than", "7d", "--dry-run", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("prune --dry-run exit=%d stderr=%s", code, stderr)
	}
	var pruneOut struct {
		DryRun     bool     `json:"dry_run"`
		FreedNames []string `json:"freed_names"`
	}
	if err := json.Unmarshal([]byte(stdout), &pruneOut); err != nil {
		t.Fatalf("decode prune json: %v", err)
	}
	if !pruneOut.DryRun || len(pruneOut.FreedNames) != 1 || pruneOut.FreedNames[0] != "ghost" {
		t.Fatalf("unexpected prune --dry-run output: %+v", pruneOut)
	}

	code, stdout, stderr = h.run(context.Background(), "rm", "shop", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("rm shop --json exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, `"removed": [`) || !strings.Contains(stdout, `"shop"`) {
		t.Fatalf("unexpected rm json output: %s", stdout)
	}

	// 7. engine ls --available --json, install, verify, rm
	code, stdout, stderr = h.run(context.Background(), "engine", "ls", "--available", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("engine ls --available --json exit=%d stderr=%s", code, stderr)
	}
	var availOut struct {
		SchemaVersion int `json:"schema_version"`
		Available     []struct {
			Spec string `json:"spec"`
		} `json:"available"`
	}
	if err := json.Unmarshal([]byte(stdout), &availOut); err != nil || availOut.SchemaVersion != 1 || len(availOut.Available) < 4 {
		t.Fatalf("unexpected engine ls --available output: err=%v out=%s", err, stdout)
	}

	code, _, stderr = h.run(context.Background(), "engine", "install", "mysql@8.4", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("engine install exit=%d stderr=%s", code, stderr)
	}
	code, stdout, stderr = h.run(context.Background(), "engine", "verify", "mysql@8.4", "--json")
	if code != sandbox.ExitOK || !strings.Contains(stdout, `"verified"`) {
		t.Fatalf("engine verify exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	code, _, stderr = h.run(context.Background(), "engine", "rm", "mysql@8.4", "--prune-templates", "--json")
	if code != sandbox.ExitOK || !h.engMgr.lastPruneTpl {
		t.Fatalf("engine rm exit=%d pruneTpl=%v stderr=%s", code, h.engMgr.lastPruneTpl, stderr)
	}

	// 8. version & help
	for _, flagArg := range []string{"version", "--version", "-v"} {
		code, stdout, stderr = h.run(context.Background(), flagArg)
		if code != sandbox.ExitOK || strings.TrimSpace(stdout) != "dbbox 1.2.3-test" {
			t.Fatalf("%s: exit=%d stdout=%q stderr=%q", flagArg, code, stdout, stderr)
		}
	}
	code, stdout, stderr = h.run(context.Background(), "help")
	if code != sandbox.ExitOK || !strings.Contains(stdout, "Sandboxes:") {
		t.Fatalf("help: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 9. Hidden __supervise and __watch dispatch without printing banner text to stdout.
	code, stdout, stderr = h.run(context.Background(), "__supervise", "--instance", "abcd2345", "--preferred-port", "23109")
	if code != sandbox.ExitOK || stdout != "" || stderr != "" {
		t.Fatalf("__supervise: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if h.sup.supLoopCalls != 1 || h.sup.supLoopInstID != "abcd2345" || h.sup.supLoopPort != 23109 {
		t.Fatalf("unexpected RunSupervisorLoop args: calls=%d id=%q port=%d", h.sup.supLoopCalls, h.sup.supLoopInstID, h.sup.supLoopPort)
	}

	code, stdout, stderr = h.run(context.Background(), "__watch", "--instance", "wxyz6789", "--preferred-port", "23110")
	if code != sandbox.ExitOK || stdout != "" || stderr != "" {
		t.Fatalf("__watch: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if h.sup.watchLoopCalls != 1 || h.sup.watchLoopInstID != "wxyz6789" || h.sup.watchLoopPort != 23110 {
		t.Fatalf("unexpected RunWatchdogLoop args: calls=%d id=%q port=%d", h.sup.watchLoopCalls, h.sup.watchLoopInstID, h.sup.watchLoopPort)
	}
}

// --- Test 7: Build Actual cmd/dbbox Binary and Execute `dbbox version` ---

func TestCLI_BuildAndRunDBBoxBinary(t *testing.T) {
	binName := "dbbox"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	outBin := filepath.Join(t.TempDir(), binName)

	// Locate module root relative to internal/sandbox/cli.
	modRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}

	// Without -buildvcs=false a git checkout would give its commit as version.
	buildCmd := exec.Command("go", "build", "-buildvcs=false", "-o", outBin, "./cmd/dbbox")
	buildCmd.Dir = modRoot
	buildCmd.Env = append(os.Environ(), "GOPROXY=off")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/dbbox failed: %v\n%s", err, string(out))
	}

	verCmd := exec.Command(outBin, "version")
	verOut, err := verCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("dbbox version failed: %v\n%s", err, string(verOut))
	}
	want := fmt.Sprintf("dbbox %s", sandbox.Version)
	if strings.TrimSpace(string(verOut)) != want {
		t.Fatalf("dbbox version=%q want %q", strings.TrimSpace(string(verOut)), want)
	}
}

func TestCLI_MariaDBAttachWithoutRepeatingEngineAndOptionalLCTN(t *testing.T) {
	h := newCLIHarness(t)
	h.appName = "myapp db"

	// Create a MariaDB instance with explicit --db and --lower-case-table-names 1.
	code, stdout, stderr := h.run(context.Background(),
		"up", "--name", "mdb", "--engine", "mariadb@11.8", "--db", "custom_db", "--lower-case-table-names", "1", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("mariadb up exit=%d stderr=%s", code, stderr)
	}
	var out struct {
		Instance struct {
			ID       string `json:"id"`
			Engine   string `json:"engine"`
			Database string `json:"database"`
		} `json:"sandbox"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if out.Instance.Engine != "mariadb" || out.Instance.Database != "custom_db" {
		t.Fatalf("unexpected mariadb instance: %+v", out.Instance)
	}
	inst, err := sandbox.ReadInstance(h.layout.InstanceJSONPath(out.Instance.ID))
	if err != nil {
		t.Fatalf("ReadInstance: %v", err)
	}
	if inst.LCTN != 1 {
		t.Fatalf("expected LCTN=1, got %d", inst.LCTN)
	}

	// Re-running `up --name mdb` without repeating --engine/--db must
	// attach cleanly (exit 0) instead of conflicting with default mysql@8.4/app.
	code, _, stderr = h.run(context.Background(), "up", "--name", "mdb", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("attach without repeating --engine/--db failed: exit=%d stderr=%s", code, stderr)
	}

	// Changing --engine on existing instance without --recreate MUST fail with ExitUsage (2).
	code, _, stderr = h.run(context.Background(), "up", "--name", "mdb", "--engine", "mysql@8.4")
	if code != sandbox.ExitUsage {
		t.Fatalf("immutable engine change expected ExitUsage (2), got %d; stderr=%s", code, stderr)
	}
	if !strings.Contains(stderr, "myapp db:") {
		t.Fatalf("expected the command name 'myapp db:' in stderr, got %q", stderr)
	}

	// down --all --rm --json cleans up everything.
	code, stdout, stderr = h.run(context.Background(), "down", "--all", "--rm", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("down --all --rm exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, `"mdb"`) {
		t.Fatalf("expected 'mdb' in down --all --rm json output, got %s", stdout)
	}
}

func TestCLI_AmbientEngineEnvAttachesToExistingMariaDB(t *testing.T) {
	h := newCLIHarness(t)

	// Create existing mariadb@11.8 sandbox with custom DB.
	code, _, stderr := h.run(context.Background(), "up", "--name", "mdb", "--engine", "mariadb@11.8", "--db", "orders_db", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("create mariadb sandbox failed: exit=%d stderr=%s", code, stderr)
	}

	// Set ambient DBBOX_ENGINE and DBBOX_ENGINE_DIR to conflicting values.
	h.envMap["DBBOX_ENGINE"] = "mysql@8.4"
	h.envMap["DBBOX_ENGINE_DIR"] = filepath.Join(h.rootDir, "unused-ambient-engine-dir")

	// Attaching while running must succeed without conflict.
	code, stdout, stderr := h.run(context.Background(), "up", "--name", "mdb", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("attach to mariadb with ambient DBBOX_ENGINE=mysql@8.4 failed: exit=%d stderr=%s", code, stderr)
	}
	var attachOut struct {
		Instance struct {
			Engine   string `json:"engine"`
			Database string `json:"database"`
		} `json:"sandbox"`
	}
	if err := json.Unmarshal([]byte(stdout), &attachOut); err != nil {
		t.Fatalf("decode attach json: %v", err)
	}
	if attachOut.Instance.Engine != "mariadb" || attachOut.Instance.Database != "orders_db" {
		t.Fatalf("unexpected attached instance: %+v", attachOut.Instance)
	}

	// Restarting after stop with ambient DBBOX_ENGINE=mysql@8.4 must also preserve mariadb.
	if c, _, serr := h.run(context.Background(), "down", "mdb"); c != sandbox.ExitOK {
		t.Fatalf("down mdb failed: exit=%d stderr=%s", c, serr)
	}
	code, stdout, stderr = h.run(context.Background(), "up", "--name", "mdb", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("restart mariadb with ambient DBBOX_ENGINE=mysql@8.4 failed: exit=%d stderr=%s", code, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &attachOut); err != nil {
		t.Fatalf("decode restart json: %v", err)
	}
	if attachOut.Instance.Engine != "mariadb" {
		t.Fatalf("expected mariadb after restart, got %q", attachOut.Instance.Engine)
	}

	// Explicit --engine flag on existing mariadb instance must still fail with ExitUsage (2).
	code, _, stderr = h.run(context.Background(), "up", "--name", "mdb", "--engine", "mysql@8.4")
	if code != sandbox.ExitUsage {
		t.Fatalf("explicit --engine conflict expected ExitUsage (2), got %d; stderr=%s", code, stderr)
	}

	// Fresh sandbox creation uses ambient DBBOX_ENGINE when --engine is omitted.
	delete(h.envMap, "DBBOX_ENGINE_DIR")
	code, stdout, stderr = h.run(context.Background(), "up", "--name", "fresh", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("fresh up with ambient DBBOX_ENGINE=mysql@8.4 failed: exit=%d stderr=%s", code, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &attachOut); err != nil {
		t.Fatalf("decode fresh json: %v", err)
	}
	if attachOut.Instance.Engine != "mysql" {
		t.Fatalf("expected fresh sandbox to use ambient DBBOX_ENGINE=mysql@8.4, got %q", attachOut.Instance.Engine)
	}
}

func TestCLI_SQLRefusesDangerousExtraArgs(t *testing.T) {
	h := newCLIHarness(t)
	if code, _, stderr := h.run(context.Background(), "up", "--name", "shop"); code != sandbox.ExitOK {
		t.Fatalf("up failed: exit=%d stderr=%s", code, stderr)
	}

	t.Setenv(testHelperEnv, "fake-sql-client")
	cases := [][]string{
		{"sql", "shop", "--", "--host=evil.com", "--local-infile=1"},
		{"sql", "shop", "--", "-P", "3306"},
		{"sql", "shop", "--", "-h", "10.0.0.1"},
		{"sql", "shop", "--", "--defaults-extra-file=/tmp/evil.cnf"},
		{"sql", "shop", "--", "--enable-local-infile"},
	}
	for _, args := range cases {
		code, stdout, stderr := h.run(context.Background(), args...)
		if ownCode(code, stderr) != sandbox.ExitRefusal {
			t.Fatalf("args=%v: exit=%d want ExitRefusal (%d); stdout=%q stderr=%q", args, code, sandbox.ExitRefusal, stdout, stderr)
		}
		if stdout != "" {
			t.Fatalf("args=%v: SQL client must not spawn when extra args are refused; stdout=%q", args, stdout)
		}
		if strings.TrimSpace(stderr) == "" {
			t.Fatalf("args=%v: expected refusal diagnostic on stderr", args)
		}
	}
}

func TestCLI_LogsLockFreeNoFollowAndMultiChunkTail(t *testing.T) {
	h := newCLIHarness(t)

	code, stdout, stderr := h.run(context.Background(), "up", "--name", "shop", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("up failed: exit=%d stderr=%s", code, stderr)
	}
	var upOut struct {
		Instance struct {
			ID string `json:"id"`
		} `json:"sandbox"`
	}
	if err := json.Unmarshal([]byte(stdout), &upOut); err != nil {
		t.Fatalf("decode up json: %v", err)
	}
	instID := upOut.Instance.ID

	// 1. Multi-chunk backward streaming (> 64 KiB across multiple chunks) while
	// Tier 2 instance.lock is held AND a corrupt snapshot metadata file exists.
	badSnapDir := filepath.Join(h.layout.SnapshotsDir(instID), "corrupt")
	if err := os.MkdirAll(badSnapDir, 0o755); err != nil {
		t.Fatalf("mkdir corrupt snap: %v", err)
	}
	if err := os.WriteFile(filepath.Join(badSnapDir, "meta.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write corrupt snap meta: %v", err)
	}

	const totalLines = 2500
	var logBuilder strings.Builder
	var last5Builder strings.Builder
	var last1000Builder strings.Builder
	for i := 1; i <= totalLines; i++ {
		line := fmt.Sprintf("entry-%05d payload=%s\n", i, strings.Repeat("x", 72))
		logBuilder.WriteString(line)
		if i > totalLines-5 {
			last5Builder.WriteString(line)
		}
		if i > totalLines-1000 {
			last1000Builder.WriteString(line)
		}
	}
	if logBuilder.Len() <= 3*64*1024 {
		t.Fatalf("expected multi-chunk test log > 192 KiB, got %d bytes", logBuilder.Len())
	}
	errLog := h.layout.ErrorLogPath(instID)
	if err := os.WriteFile(errLog, []byte(logBuilder.String()), 0o600); err != nil {
		t.Fatalf("write error.log: %v", err)
	}

	// Hold Tier 2 instance.lock while invoking logs --tail 5 and --tail 1000.
	ilock, err := flock.Acquire(context.Background(), h.layout.InstanceLockPath(instID))
	if err != nil {
		t.Fatalf("acquire Tier 2 instance.lock: %v", err)
	}
	defer func() { _ = ilock.Release() }()

	lockCtx, lockCancel := context.WithTimeout(context.Background(), time.Minute)
	defer lockCancel()

	code, stdout, stderr = h.run(lockCtx, "logs", "shop", "--tail", "5")
	if code != sandbox.ExitOK {
		t.Fatalf("logs --tail 5 under held instance.lock failed: exit=%d stderr=%s", code, stderr)
	}
	if stdout != last5Builder.String() {
		t.Fatalf("logs --tail 5 mismatch:\ngot=%q\nwant=%q", stdout, last5Builder.String())
	}
	if strings.ContainsRune(stdout, 0) {
		t.Fatalf("logs --tail 5 output contained NUL byte")
	}

	code, stdout, stderr = h.run(lockCtx, "logs", "shop", "--tail", "1000")
	if code != sandbox.ExitOK {
		t.Fatalf("logs --tail 1000 failed: exit=%d stderr=%s", code, stderr)
	}
	if stdout != last1000Builder.String() {
		t.Fatalf("logs --tail 1000 mismatch (got %d bytes want %d bytes)", len(stdout), last1000Builder.Len())
	}
	if strings.ContainsRune(stdout, 0) {
		t.Fatalf("logs --tail 1000 output contained NUL byte")
	}

	// 2. Non-regular file (directory) must be refused with ExitRefusal (3).
	loadLog := h.layout.LoadLogPath(instID)
	if err := os.MkdirAll(loadLog, 0o755); err != nil {
		t.Fatalf("mkdir load.log dir: %v", err)
	}
	code, stdout, stderr = h.run(context.Background(), "logs", "shop", "--load")
	if code != sandbox.ExitRefusal {
		t.Fatalf("logs on directory expected ExitRefusal (3), got %d; stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 3. Symlink or Windows NTFS junction must be refused with ExitRefusal (3).
	supLog := h.layout.SupervisorLogPath(instID)
	_ = os.RemoveAll(supLog)
	if runtime.GOOS == "windows" {
		targetDir := filepath.Join(t.TempDir(), "junc-target")
		if err := os.MkdirAll(targetDir, 0o755); err != nil {
			t.Fatalf("mkdir junction target: %v", err)
		}
		mkCmd := exec.Command("cmd", "/c", "mklink", "/J", supLog, targetDir)
		if out, mkErr := mkCmd.CombinedOutput(); mkErr != nil {
			t.Fatalf("create NTFS junction via mklink /J: %v\n%s", mkErr, string(out))
		}
		defer func() { _ = os.Remove(supLog) }()
		code, stdout, stderr = h.run(context.Background(), "logs", "shop", "--supervisor")
		if code != sandbox.ExitRefusal {
			t.Fatalf("logs on NTFS junction expected ExitRefusal (3), got %d; stdout=%q stderr=%q", code, stdout, stderr)
		}
	} else {
		symTarget := filepath.Join(t.TempDir(), "secret.log")
		if err := os.WriteFile(symTarget, []byte("secret-data\n"), 0o600); err != nil {
			t.Fatalf("write symlink target: %v", err)
		}
		if err := os.Symlink(symTarget, supLog); err != nil {
			t.Fatalf("create symlink: %v", err)
		}
		code, stdout, stderr = h.run(context.Background(), "logs", "shop", "--supervisor")
		if code != sandbox.ExitRefusal {
			t.Fatalf("logs on symlink expected ExitRefusal (3), got %d; stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout, "secret-data") {
			t.Fatalf("logs followed symlink and leaked target content")
		}
	}

	// 4. Delete + recreate during --follow resets offset to 0 without skipping bytes.
	if err := os.WriteFile(errLog, []byte(strings.Repeat("old-log-content-line\n", 10)), 0o600); err != nil {
		t.Fatalf("seed error.log for delete+recreate: %v", err)
	}
	followCtx, followCancel := context.WithCancel(context.Background())
	var followOut followedLog
	var followErr bytes.Buffer
	followDone := make(chan int, 1)
	go func() {
		cfg := cli.Config{
			Command:        "dbbox",
			ManagerFactory: func(_ sandbox.Options) (*manager.Manager, error) { return h.mgr, nil },
			Stdout:         &followOut,
			Stderr:         &followErr,
			Getwd:          func() (string, error) { return h.projDir, nil },
		}
		followDone <- cli.Run(followCtx, []string{"logs", "shop", "--tail", "1", "--follow"}, cfg)
	}()
	followOut.waitFor("old-log-content-line\n")
	if err := os.Remove(errLog); err != nil {
		t.Fatalf("remove error.log: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	const recreatedContent = "recreated-byte-zero-line\n"
	if err := os.WriteFile(errLog, []byte(recreatedContent), 0o600); err != nil {
		t.Fatalf("recreate error.log: %v", err)
	}
	followOut.waitFor(recreatedContent)
	followCancel()
	if fCode := <-followDone; fCode != sandbox.ExitOK {
		t.Fatalf("logs --follow delete+recreate exit=%d stderr=%s", fCode, followErr.String())
	}
	if got, want := followOut.String(), "old-log-content-line\n"+recreatedContent; got != want {
		t.Fatalf("logs --follow after delete+recreate got %q want %q", got, want)
	}
}

func TestCLI_ChildExitCodeNeverNegative(t *testing.T) {
	if got := cli.ChildExitCodeForTest(nil); got != sandbox.ExitOK {
		t.Fatalf("childExitCode(nil) = %d want %d", got, sandbox.ExitOK)
	}
	if got := cli.ChildExitCodeForTest(&exec.ExitError{}); got != sandbox.ExitRuntime {
		t.Fatalf("childExitCode(empty ExitError) = %d want %d", got, sandbox.ExitRuntime)
	}

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv(testHelperEnv, "exec-child")

	// Normal non-zero exit code propagates verbatim.
	cmd := exec.Command(selfExe, "42")
	runErr := cmd.Run()
	var ee *exec.ExitError
	if !errors.As(runErr, &ee) {
		t.Fatalf("expected *exec.ExitError, got %v", runErr)
	}
	if got := cli.ChildExitCodeForTest(ee); got != 42 {
		t.Fatalf("childExitCode(exit 42) = %d want 42", got)
	}

	// Terminated/killed child never yields a negative exit code.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	killCmd := exec.CommandContext(ctx, selfExe, "0")
	// Hold stdin open? exec-child exits fast; spawn fake-sql-client which blocks reading stdin.
	killCmd.Env = append(os.Environ(), testHelperEnv+"=fake-sql-client")
	stdinPipe, err := killCmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	defer func() { _ = stdinPipe.Close() }()
	if err := killCmd.Start(); err != nil {
		t.Fatalf("start child for kill test: %v", err)
	}
	_ = killCmd.Process.Kill()
	waitErr := killCmd.Wait()
	var killEE *exec.ExitError
	if !errors.As(waitErr, &killEE) {
		t.Fatalf("expected *exec.ExitError on killed child, got %v", waitErr)
	}
	gotKillCode := cli.ChildExitCodeForTest(killEE)
	if gotKillCode < 1 {
		t.Fatalf("childExitCode(killed child) = %d, must never be < 1", gotKillCode)
	}
}

func TestNoSandboxPrefix(t *testing.T) {
	h := newCLIHarness(t)
	for _, args := range [][]string{{"sandbox", "ls"}, {"sandbox"}, {"help", "sandbox", "up"}} {
		if code, _, stderr := h.run(context.Background(), args...); code != sandbox.ExitUsage || !strings.Contains(stderr, `"sandbox"`) {
			t.Errorf("%q: exit %d, %s", args, code, stderr)
		}
	}
	if _, help, _ := h.run(context.Background(), "help"); strings.Contains(help, "dbbox sandbox") {
		t.Errorf("the help offers the prefix:\n%s", help)
	}
}

func TestCLI_EmbedderCommandNameEphemeralHintAndPruneOrphans(t *testing.T) {
	h := newCLIHarness(t)

	// 1. A program that offers the commands as "myapp db up".
	var capturedOpts sandbox.Options
	var stdout, stderr bytes.Buffer
	cfg := cli.Config{
		Command: "myapp db",
		Version: "2.0.0-test",
		SandboxOptions: sandbox.Options{
			CacheDir:   h.layout.CacheDir,
			StateDir:   h.layout.StateDir,
			RuntimeDir: h.layout.RuntimeDir,
			SelfCmd:    []string{"db", "__supervise"},
		},
		ManagerFactory: func(opts sandbox.Options) (*manager.Manager, error) {
			capturedOpts = opts
			return h.mgr, nil
		},
		Stdout: &stdout,
		Stderr: &stderr,
		Getwd:  func() (string, error) { return h.projDir, nil },
	}

	code := cli.Run(context.Background(), []string{"up", "--name", "emb"}, cfg)
	if code != sandbox.ExitOK {
		t.Fatalf("embedder sandbox up exit=%d stderr=%s", code, stderr.String())
	}
	if len(capturedOpts.SelfCmd) != 2 || capturedOpts.SelfCmd[0] != "db" || capturedOpts.SelfCmd[1] != "__supervise" {
		t.Fatalf("expected SelfCmd=[db __supervise], got %v", capturedOpts.SelfCmd)
	}
	if !strings.Contains(stdout.String(), "myapp db dsn emb --with-password") ||
		!strings.Contains(stdout.String(), "myapp db exec emb -- <cmd>") {
		t.Fatalf("expected the command name 'myapp db' in up hints, got:\n%s", stdout.String())
	}

	// 2. The dsn hint uses the command name.
	stdout.Reset()
	stderr.Reset()
	code = cli.Run(context.Background(), []string{"dsn", "emb"}, cfg)
	if code != sandbox.ExitOK {
		t.Fatalf("embedder sandbox dsn exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "myapp db exec emb -- <cmd>") {
		t.Fatalf("expected 'myapp db exec emb' in dsn stderr hint, got %q", stderr.String())
	}

	// 3. So does a failure of run.
	stdout.Reset()
	stderr.Reset()
	code = cli.Run(context.Background(), []string{"run"}, cfg)
	if ownCode(code, stderr.String()) != sandbox.ExitUsage {
		t.Fatalf("embedder sandbox run usage exit=%d want %d", code, sandbox.ExitUsage)
	}
	if !strings.Contains(stderr.String(), "myapp db: setup failed (code 2)") {
		t.Fatalf("expected 'myapp db: setup failed' in stderr, got %q", stderr.String())
	}

	// 4. Ephemeral human output omits dsn/exec hint (since ephemeral instances are unregistered).
	ephCtx, ephCancel := context.WithCancel(context.Background())
	defer ephCancel()
	var ephOut, ephErr bytes.Buffer
	var ephMu sync.Mutex
	ephWriter := writerFunc(func(p []byte) (int, error) {
		ephMu.Lock()
		n, err := ephOut.Write(p)
		ready := strings.Contains(ephOut.String(), "when you press Ctrl+C")
		ephMu.Unlock()
		if ready {
			ephCancel()
		}
		return n, err
	})
	ephCfg := cli.Config{
		Command:        "dbbox",
		ManagerFactory: func(_ sandbox.Options) (*manager.Manager, error) { return h.mgr, nil },
		Stdout:         ephWriter,
		Stderr:         &ephErr,
		Getwd:          func() (string, error) { return h.projDir, nil },
	}
	if c := cli.Run(ephCtx, []string{"up", "--ephemeral"}, ephCfg); c != sandbox.ExitOK {
		t.Fatalf("up --ephemeral human exit=%d stderr=%s", c, ephErr.String())
	}
	ephText := ephOut.String()
	if !strings.Contains(ephText, "Credentials:") {
		t.Fatalf("expected Credentials line in ephemeral output, got:\n%s", ephText)
	}
	if strings.Contains(ephText, "dsn ") || strings.Contains(ephText, "exec ") {
		t.Fatalf("ephemeral output must omit dsn/exec hints, got:\n%s", ephText)
	}

	// 5. prune human output renders StoppedOrphans count.
	code, pOut, pErr := h.run(context.Background(), "prune", "--dry-run")
	if code != sandbox.ExitOK {
		t.Fatalf("prune --dry-run human exit=%d stderr=%s", code, pErr)
	}
	if !strings.Contains(pOut, "server(s) stopped") {
		t.Fatalf("expected a stopped server in prune human output, got %q", pOut)
	}
}

func TestCLI_ReviewMinorsRegression(t *testing.T) {
	h := newCLIHarness(t)
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	// 1. The hidden commands reject path traversal / invalid IDs with ExitUsage (2).
	for _, badID := range []string{"../escape", "ABCDEF12", "short", "toolong12", " abcd1234", "abcd_123"} {
		code, _, stderr := h.run(context.Background(), "__supervise", "--instance", badID)
		if code != sandbox.ExitUsage {
			t.Fatalf("__supervise --instance %q exit=%d want ExitUsage (%d); stderr=%s", badID, code, sandbox.ExitUsage, stderr)
		}
	}

	// 2. engine verify <spec> ignores unrelated corrupt cached engines.
	h.engMgr.installed = []engine.InstalledEngine{
		{
			Key:      engine.EngineCacheKey("mysql", "8.4.13", runtime.GOOS, runtime.GOARCH),
			Family:   "mysql",
			Version:  "8.4.13",
			OS:       runtime.GOOS,
			Arch:     runtime.GOARCH,
			BaseDir:  h.engMgr.baseDir,
			Verified: true,
		},
		{
			Key:      engine.EngineCacheKey("mariadb", "11.8.3", runtime.GOOS, runtime.GOARCH),
			Family:   "mariadb",
			Version:  "11.8.3",
			OS:       runtime.GOOS,
			Arch:     runtime.GOARCH,
			BaseDir:  filepath.Join(h.rootDir, "corrupt-mariadb"),
			Verified: false,
		},
	}
	code, stdout, stderr := h.run(context.Background(), "engine", "verify", "mysql@8.4", "--json")
	if code != sandbox.ExitOK {
		t.Fatalf("engine verify mysql@8.4 should ignore unrelated corrupt mariadb: exit=%d stderr=%s", code, stderr)
	}
	var verOut struct {
		Verified []manager.Engine `json:"verified"`
	}
	if err := json.Unmarshal([]byte(stdout), &verOut); err != nil {
		t.Fatalf("decode engine verify json: %v\nraw=%s", err, stdout)
	}
	if len(verOut.Verified) != 1 || verOut.Verified[0].Engine != "mysql" {
		t.Fatalf("expected only mysql@8.4 in verified output, got %+v", verOut.Verified)
	}
	// Verifying all cached engines (no spec) must still catch the corrupt mariadb entry.
	code, _, _ = h.run(context.Background(), "engine", "verify")
	if code != sandbox.ExitIntegrity {
		t.Fatalf("engine verify (all) expected ExitIntegrity (%d) for corrupt mariadb, got %d", sandbox.ExitIntegrity, code)
	}

	// 3. run rejects --ephemeral=false (and --ephemeral) with ExitUsage (2).
	for _, flagTok := range []string{"--ephemeral=false", "--ephemeral"} {
		code, _, stderr := h.run(context.Background(), "run", flagTok, "--", selfExe, "0")
		if ownCode(code, stderr) != sandbox.ExitUsage {
			t.Fatalf("run %s expected ExitUsage (%d), got %d; stderr=%s", flagTok, sandbox.ExitUsage, code, stderr)
		}
	}

	// 4. writeRunStatusFile rejects existing directory and reparse point/symlink with ExitRefusal (3).
	dirStatus := filepath.Join(t.TempDir(), "status-dir")
	if err := os.MkdirAll(dirStatus, 0o755); err != nil {
		t.Fatalf("mkdir status-dir: %v", err)
	}
	if err := cli.WriteRunStatusFileForTest(dirStatus); sandbox.ExitCode(err) != sandbox.ExitRefusal {
		t.Fatalf("writeRunStatusFile(dir) exit=%d want ExitRefusal (%d); err=%v", sandbox.ExitCode(err), sandbox.ExitRefusal, err)
	}
	code, _, stderr = h.run(context.Background(), "run", "--sandbox-status-file", dirStatus, "--", selfExe, "0")
	if ownCode(code, stderr) != sandbox.ExitRefusal {
		t.Fatalf("run --sandbox-status-file <dir> exit=%d want ExitRefusal (%d); stderr=%s", code, sandbox.ExitRefusal, stderr)
	}
	if len(h.sup.ephemeralIDs) != 0 {
		t.Fatalf("expected no ephemeral sandbox booted when --sandbox-status-file is refused, got %d", len(h.sup.ephemeralIDs))
	}

	if runtime.GOOS == "windows" {
		juncTarget := filepath.Join(t.TempDir(), "status-junc-target")
		if err := os.MkdirAll(juncTarget, 0o755); err != nil {
			t.Fatalf("mkdir status-junc-target: %v", err)
		}
		juncPath := filepath.Join(t.TempDir(), "status-junc.json")
		mkCmd := exec.Command("cmd", "/c", "mklink", "/J", juncPath, juncTarget)
		if out, mkErr := mkCmd.CombinedOutput(); mkErr != nil {
			t.Fatalf("create status NTFS junction: %v\n%s", mkErr, string(out))
		}
		defer func() { _ = os.Remove(juncPath) }()
		if err := cli.WriteRunStatusFileForTest(juncPath); sandbox.ExitCode(err) != sandbox.ExitRefusal {
			t.Fatalf("writeRunStatusFile(junction) exit=%d want ExitRefusal (%d); err=%v", sandbox.ExitCode(err), sandbox.ExitRefusal, err)
		}
		code, _, stderr = h.run(context.Background(), "run", "--sandbox-status-file", juncPath, "--", selfExe, "0")
		if ownCode(code, stderr) != sandbox.ExitRefusal {
			t.Fatalf("run --sandbox-status-file <junction> exit=%d want ExitRefusal (%d); stderr=%s", code, sandbox.ExitRefusal, stderr)
		}
	} else {
		targetFile := filepath.Join(t.TempDir(), "real.txt")
		if err := os.WriteFile(targetFile, []byte("untouched"), 0o600); err != nil {
			t.Fatalf("write target file: %v", err)
		}
		symPath := filepath.Join(t.TempDir(), "status-sym.json")
		if err := os.Symlink(targetFile, symPath); err != nil {
			t.Fatalf("symlink status path: %v", err)
		}
		if err := cli.WriteRunStatusFileForTest(symPath); sandbox.ExitCode(err) != sandbox.ExitRefusal {
			t.Fatalf("writeRunStatusFile(symlink) exit=%d want ExitRefusal (%d); err=%v", sandbox.ExitCode(err), sandbox.ExitRefusal, err)
		}
		code, _, stderr = h.run(context.Background(), "run", "--sandbox-status-file", symPath, "--", selfExe, "0")
		if ownCode(code, stderr) != sandbox.ExitRefusal {
			t.Fatalf("run --sandbox-status-file <symlink> exit=%d want ExitRefusal (%d); stderr=%s", code, sandbox.ExitRefusal, stderr)
		}
		raw, _ := os.ReadFile(targetFile)
		if string(raw) != "untouched" {
			t.Fatalf("symlink target was modified: %q", string(raw))
		}
	}
}

func readEnvJSON(t *testing.T, path string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read env json %q: %v", path, err)
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode env json %q: %v", path, err)
	}
	return m
}
