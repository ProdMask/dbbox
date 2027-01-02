package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/internal/proctest"
	"github.com/ProdMask/dbbox/internal/sandbox/port"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
)

const helperEnvVar = "GO_WANT_HELPER_PROCESS"

func TestMain(m *testing.M) {
	proctest.Main()
	if os.Getenv(helperEnvVar) == "1" {
		os.Exit(runTestHelperProcess(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// --- Test Helper Subprocess Dispatcher ---

func runTestHelperProcess(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "helper: missing subcommand")
		return 2
	}
	switch args[0] {
	case "__supervise":
		return runHelperSupervise(args[1:])
	case "__watch":
		return runHelperWatch(args[1:])
	case "__up_in_job":
		return runHelperUpInJob(args[1:])
	case "__ephemeral_parent":
		return runHelperEphemeralParent(args[1:])
	case "__fakedb":
		return runHelperFakeDB(args[1:])
	case "__sleeper", "__canary":
		return runHelperSleeper(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "helper: unknown subcommand %q\n", args[0])
		return 2
	}
}

func helperLayoutFromEnv() sandbox.Layout {
	return sandbox.Layout{
		CacheDir:   os.Getenv("DBBOX_TEST_CACHE_DIR"),
		StateDir:   os.Getenv("DBBOX_TEST_STATE_DIR"),
		RuntimeDir: os.Getenv("DBBOX_TEST_RUNTIME_DIR"),
	}
}

func helperManagerFromEnv() *Manager {
	layout := helperLayoutFromEnv()
	hooks := &fakeDBHooks{
		fakeDBBin:     os.Getenv("DBBOX_TEST_FAKEDB_BIN"),
		mode:          os.Getenv("DBBOX_TEST_FAKEDB_MODE"),
		markerFile:    os.Getenv("DBBOX_TEST_MARKER_FILE"),
		pidFile:       os.Getenv("DBBOX_TEST_PID_FILE"),
		spawnMarker:   os.Getenv("DBBOX_TEST_SPAWN_MARKER"),
		readyDelayMS:  parseEnvInt("DBBOX_TEST_READY_DELAY_MS", 0),
		crashAfterMS:  parseEnvInt("DBBOX_TEST_CRASH_AFTER_MS", 0),
		reconcileFile: os.Getenv("DBBOX_TEST_RECONCILE_FILE"),
		stopDelayMS:   parseEnvInt("DBBOX_TEST_STOP_DELAY_MS", 0),
	}
	mgr := &Manager{
		Layout:   layout,
		SelfCmd:  []string{"__supervise"},
		WatchCmd: []string{"__watch"},
		Hooks:    hooks,
		ExtraEnv: []string{helperEnvVar + "=1"},
	}
	if ms := parseEnvInt("DBBOX_TEST_IDLE_POLL_MS", 0); ms > 0 {
		mgr.IdlePollInterval = time.Duration(ms) * time.Millisecond
	}
	if ms := parseEnvInt("DBBOX_TEST_SHUTDOWN_GRACE_MS", 0); ms > 0 {
		mgr.ShutdownGrace = time.Duration(ms) * time.Millisecond
	}
	if hooks.reconcileFile != "" {
		mgr.ReconcileIntent = func(instDir string) error {
			return os.WriteFile(hooks.reconcileFile, []byte(instDir), 0o600)
		}
	}
	return mgr
}

func parseHelperInstanceArgs(args []string) (instID string, prefPort int) {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--instance":
			if i+1 < len(args) {
				instID = args[i+1]
				i++
			}
		case "--preferred-port":
			if i+1 < len(args) {
				prefPort, _ = strconv.Atoi(args[i+1])
				i++
			}
		}
	}
	return instID, prefPort
}

func runHelperSupervise(args []string) int {
	reportFromSupervisor()
	instID, prefPort := parseHelperInstanceArgs(args)
	mgr := helperManagerFromEnv()
	if err := mgr.RunSupervisorLoop(context.Background(), instID, prefPort); err != nil {
		return sandbox.ExitCode(err)
	}
	return 0
}

func runHelperWatch(args []string) int {
	instID, prefPort := parseHelperInstanceArgs(args)
	mgr := helperManagerFromEnv()
	if err := mgr.RunWatchdogLoop(context.Background(), instID, prefPort); err != nil {
		return sandbox.ExitCode(err)
	}
	return 0
}

type ephemeralReadyInfo struct {
	DBPID     int    `json:"db_pid"`
	DBStartID string `json:"db_start_id"`
	Port      int    `json:"port"`
}

func runHelperEphemeralParent(args []string) int {
	instID, _ := parseHelperInstanceArgs(args)
	readyFile := os.Getenv("DBBOX_TEST_READY_FILE")
	mgr := helperManagerFromEnv()
	inst, err := sandbox.ReadInstance(mgr.Layout.InstanceJSONPath(instID))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read instance: %v\n", err)
		return 1
	}
	err = mgr.RunEphemeral(context.Background(), inst, func(rt sandbox.RuntimeState) error {
		info := ephemeralReadyInfo{
			DBPID:     rt.DBPID,
			DBStartID: rt.DBStartID,
			Port:      rt.Port,
		}
		b, _ := json.Marshal(info)
		if err := sandbox.AtomicWriteFile(readyFile, b, 0o600); err != nil {
			return err
		}
		// Block until killed by parent test to verify OS orphan-kill containment.
		<-time.After(10 * time.Minute)
		return nil
	})
	if err != nil {
		return sandbox.ExitCode(err)
	}
	return 0
}

func runHelperSleeper(args []string) int {
	var readyFile string
	for i := 0; i < len(args); i++ {
		if args[i] == "--ready-file" && i+1 < len(args) {
			readyFile = args[i+1]
			i++
		}
	}
	if readyFile != "" {
		_ = os.WriteFile(readyFile, []byte(strconv.Itoa(os.Getpid())), 0o600)
	}
	<-time.After(10 * time.Minute)
	return 0
}

func runHelperFakeDB(args []string) int {
	reportFromServer()
	var (
		portNum      int
		dataDir      string
		ownerID      string
		mode         string
		markerFile   string
		pidFile      string
		readyDelayMS int
		crashAfterMS int
		stopDelayMS  int
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case strings.HasPrefix(arg, "--port="):
			portNum, _ = strconv.Atoi(strings.TrimPrefix(arg, "--port="))
		case arg == "--port" && i+1 < len(args):
			portNum, _ = strconv.Atoi(args[i+1])
			i++
		case strings.HasPrefix(arg, "--datadir="):
			dataDir = strings.TrimPrefix(arg, "--datadir=")
		case arg == "--datadir" && i+1 < len(args):
			dataDir = args[i+1]
			i++
		case strings.HasPrefix(arg, "--owner-id="):
			ownerID = strings.TrimPrefix(arg, "--owner-id=")
		case strings.HasPrefix(arg, "--mode="):
			mode = strings.TrimPrefix(arg, "--mode=")
		case strings.HasPrefix(arg, "--marker-file="):
			markerFile = strings.TrimPrefix(arg, "--marker-file=")
		case strings.HasPrefix(arg, "--pid-file="):
			pidFile = strings.TrimPrefix(arg, "--pid-file=")
		case strings.HasPrefix(arg, "--ready-delay-ms="):
			readyDelayMS, _ = strconv.Atoi(strings.TrimPrefix(arg, "--ready-delay-ms="))
		case strings.HasPrefix(arg, "--crash-after-ms="):
			crashAfterMS, _ = strconv.Atoi(strings.TrimPrefix(arg, "--crash-after-ms="))
		case strings.HasPrefix(arg, "--stop-delay-ms="):
			stopDelayMS, _ = strconv.Atoi(strings.TrimPrefix(arg, "--stop-delay-ms="))
		}
	}

	if pidFile != "" {
		info, _ := procinfo.Inspect(os.Getpid())
		b, _ := json.Marshal(ephemeralReadyInfo{
			DBPID:     os.Getpid(),
			DBStartID: info.StartID,
			Port:      portNum,
		})
		_ = sandbox.AtomicWriteFile(pidFile, b, 0o600)
	}

	if mode == "bind-conflict-once" && markerFile != "" {
		if _, err := os.Stat(markerFile); errors.Is(err, os.ErrNotExist) {
			_ = os.WriteFile(markerFile, []byte(strconv.Itoa(portNum)), 0o600)
			fmt.Fprintf(os.Stderr, "2026-12-26T00:00:00Z [ERROR] Can't start server: Bind on TCP/IP port: Address already in use (WSAEADDRINUSE) on port %d\n", portNum)
			return 1
		}
	}

	if mode == "fail-once" && markerFile != "" {
		if f, err := os.OpenFile(markerFile, os.O_CREATE|os.O_EXCL, 0o600); err == nil {
			_ = f.Close()
			time.Sleep(700 * time.Millisecond)
			fmt.Fprintln(os.Stderr, "2026-12-26T00:00:00Z [ERROR] this start fails")
			return 1
		}
	}

	if readyDelayMS > 0 {
		time.Sleep(time.Duration(readyDelayMS) * time.Millisecond)
	}

	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", portNum))
	if err != nil {
		fmt.Fprintf(os.Stderr, "2026-12-26T00:00:00Z [ERROR] Can't start server: Bind on TCP/IP port: %v\n", err)
		return 1
	}
	defer func() { _ = ln.Close() }()

	if crashAfterMS > 0 {
		go func() {
			time.Sleep(time.Duration(crashAfterMS) * time.Millisecond)
			fmt.Fprintln(os.Stderr, "2026-12-26T00:00:00Z [ERROR] simulated fatal InnoDB crash")
			os.Exit(42)
		}()
	}

	var questions atomic.Int64
	questions.Store(10)
	shutdownCh := make(chan struct{})
	var shutdownOnce sync.Once

	// Like the real servers it takes SIGTERM for SHUTDOWN.
	termCh := make(chan os.Signal, 1)
	signal.Notify(termCh, syscall.SIGTERM)
	go func() {
		<-termCh
		if mode != "hang-shutdown" {
			shutdownOnce.Do(func() { close(shutdownCh) })
		}
	}()
	go func() {
		<-shutdownCh
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-shutdownCh:
				time.Sleep(time.Duration(stopDelayMS) * time.Millisecond)
				if mode == "crash-at-shutdown" {
					fmt.Fprintln(os.Stderr, "[ERROR] simulated crash during shutdown")
					return 3
				}
				_ = os.WriteFile(filepath.Join(dataDir, cleanMarker), nil, 0o600)
				fmt.Fprintln(os.Stderr, "2026-12-26T00:00:00Z [Note] fakedb-mysqld: Shutdown complete")
				if mode == "crash-after-shutdown" {
					return 3
				}
				return 0
			default:
				return 1
			}
		}
		go func(c net.Conn) {
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			line, rerr := bufio.NewReader(c).ReadString('\n')
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				return
			}
			cmd := strings.TrimSpace(line)
			switch {
			case cmd == "PING":
				_, _ = fmt.Fprintf(c, "OK %s %s\n", ownerID, dataDir)
			case cmd == "STATUS":
				q := questions.Add(1)
				_, _ = fmt.Fprintf(c, "THREADS 1 QUESTIONS %d\n", q)
			case strings.HasPrefix(cmd, "SHUTDOWN"):
				if mode == "refuse-shutdown" {
					_, _ = fmt.Fprintln(c, "ERR too many connections")
					return
				}
				if mode == "hang-shutdown" {
					// Simulate wedged daemon ignoring graceful SQL SHUTDOWN.
					time.Sleep(30 * time.Second)
					return
				}
				_, _ = fmt.Fprintln(c, "BYE")
				shutdownOnce.Do(func() { close(shutdownCh) })
			default:
				_, _ = fmt.Fprintln(c, "ERR unknown")
			}
		}(conn)
	}
}

// --- Fake DaemonHooks talking to fakedb over loopback TCP ---

type fakeDBHooks struct {
	fakeDBBin     string
	mode          string
	markerFile    string
	pidFile       string
	spawnMarker   string
	readyDelayMS  int
	crashAfterMS  int
	reconcileFile string
	stopDelayMS   int
}

// cleanMarker is written into the data folder by a fake server that has shut
// down in its own time.
const cleanMarker = "clean-shutdown"

func (h *fakeDBHooks) ExpectedExeNames(_ string) []string {
	return []string{"fakedb-mysqld"}
}

func (h *fakeDBHooks) BuildStartArgs(inst sandbox.Instance, portNum int, _ string, _ string) (string, []string, error) {
	if h.spawnMarker != "" {
		_ = os.WriteFile(h.spawnMarker, []byte("spawned"), 0o600)
	}
	dataDir := filepath.Join(filepath.Dir(filepath.Dir(inst.EngineDir)), "data")
	// Prefer layout-derived datadir stored in inst.EngineDir when set by test fixture.
	if inst.EngineDir != "" {
		dataDir = inst.EngineDir
	}
	args := []string{
		"__fakedb",
		fmt.Sprintf("--port=%d", portNum),
		fmt.Sprintf("--datadir=%s", dataDir),
		fmt.Sprintf("--owner-id=%s", inst.OwnerID),
	}
	if h.mode != "" {
		args = append(args, "--mode="+h.mode)
	}
	if h.markerFile != "" {
		args = append(args, "--marker-file="+h.markerFile)
	}
	if h.pidFile != "" {
		args = append(args, "--pid-file="+h.pidFile)
	}
	if h.readyDelayMS > 0 {
		args = append(args, fmt.Sprintf("--ready-delay-ms=%d", h.readyDelayMS))
	}
	if h.crashAfterMS > 0 {
		args = append(args, fmt.Sprintf("--crash-after-ms=%d", h.crashAfterMS))
	}
	if h.stopDelayMS > 0 {
		args = append(args, fmt.Sprintf("--stop-delay-ms=%d", h.stopDelayMS))
	}
	return h.fakeDBBin, args, nil
}

func (h *fakeDBHooks) GenerateBootstrapSQL(inst sandbox.Instance, _ sandbox.Credentials) (string, error) {
	return fmt.Sprintf("-- bootstrap %s\n", inst.ID), nil
}

func (h *fakeDBHooks) GeneratePerBootInitSQL(inst sandbox.Instance, _ sandbox.Credentials) (string, error) {
	return fmt.Sprintf("-- init %s\n", inst.ID), nil
}

func (h *fakeDBHooks) WaitAndVerifyReady(ctx context.Context, inst sandbox.Instance, portNum int, _ string, _ sandbox.Credentials) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		// The server of another test run can have the port. Then ours is about to end
		// with a bind error, and the next port is tried.
		if resp, err := fakeDBQuery(ctx, portNum, "PING"); err == nil && strings.HasPrefix(resp, "OK "+inst.OwnerID+" ") {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (h *fakeDBHooks) QueryIdleStatus(ctx context.Context, _ sandbox.Instance, portNum int, _ string, _ sandbox.Credentials) (int64, int64, error) {
	resp, err := fakeDBQuery(ctx, portNum, "STATUS")
	if err != nil {
		return 0, 0, err
	}
	var threads, questions int64
	if _, err := fmt.Sscanf(resp, "THREADS %d QUESTIONS %d", &threads, &questions); err != nil {
		return 0, 0, fmt.Errorf("parse fake status %q: %w", resp, err)
	}
	return threads, questions, nil
}

func (h *fakeDBHooks) QuiesceAndShutdown(ctx context.Context, _ sandbox.Instance, portNum int, _ string, _ sandbox.Credentials, fast bool) error {
	cmd := "SHUTDOWN"
	if fast {
		cmd = "SHUTDOWN FAST"
	}
	resp, err := fakeDBQuery(ctx, portNum, cmd)
	if err != nil {
		return err
	}
	if resp != "BYE" {
		return fmt.Errorf("unexpected shutdown response %q", resp)
	}
	return nil
}

func (h *fakeDBHooks) ClassifyStartupError(_ string, exitCode int, errorLogTail string) *sandbox.DiagnosedError {
	if port.IsBindConflictError(errorLogTail) {
		return &sandbox.DiagnosedError{
			Reason:    sandbox.ReasonPortInUse,
			Retryable: true,
			Summary:   "TCP port conflict",
		}
	}
	return &sandbox.DiagnosedError{
		Summary: fmt.Sprintf("daemon failed with exit %d: %s", exitCode, strings.TrimSpace(errorLogTail)),
	}
}

func fakeDBQuery(ctx context.Context, portNum int, command string) (string, error) {
	var d net.Dialer
	d.Timeout = 500 * time.Millisecond
	conn, err := d.DialContext(ctx, "tcp4", fmt.Sprintf("127.0.0.1:%d", portNum))
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(1 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	if _, err := fmt.Fprintf(conn, "%s\n", command); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// --- Test Fixtures ---

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func copySelfBinary(t *testing.T, dir, baseName string) string {
	t.Helper()
	srcPath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	dstPath := filepath.Join(dir, baseName+exeSuffix())
	src, err := os.Open(srcPath)
	if err != nil {
		t.Fatalf("open test binary: %v", err)
	}
	defer func() { _ = src.Close() }()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatalf("create copied binary %q: %v", dstPath, err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		t.Fatalf("copy binary: %v", err)
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		t.Fatalf("sync binary: %v", err)
	}
	if err := dst.Close(); err != nil {
		t.Fatalf("close binary: %v", err)
	}
	return dstPath
}

type testFixture struct {
	layout    sandbox.Layout
	fakeDBBin string
	binDir    string
}

func newTestFixture(t *testing.T) *testFixture {
	t.Helper()
	root := t.TempDir()
	// Keep runtime dir short on macOS/Linux to stay well under AF_UNIX 104-byte limit.
	runtimeDir := filepath.Join(root, "r")
	if runtime.GOOS != "windows" && len(filepath.Join(runtimeDir, "c", "12345678-12345678.sock")) >= 95 {
		shortTmp, err := os.MkdirTemp("/tmp", "dbboxt-*")
		if err == nil {
			t.Cleanup(func() { _ = os.RemoveAll(shortTmp) })
			runtimeDir = shortTmp
		}
	}
	layout := sandbox.Layout{
		CacheDir:   filepath.Join(root, "cache"),
		StateDir:   filepath.Join(root, "s"),
		RuntimeDir: runtimeDir,
	}
	for _, d := range []string{layout.CacheDir, layout.StateDir, layout.RuntimeDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir binDir: %v", err)
	}
	fakeDBBin := copySelfBinary(t, binDir, "fakedb-mysqld")
	return &testFixture{
		layout:    layout,
		fakeDBBin: fakeDBBin,
		binDir:    binDir,
	}
}

func (f *testFixture) createInstance(t *testing.T, name string, mutate func(*sandbox.Instance)) sandbox.Instance {
	t.Helper()
	id, err := sandbox.GenerateID()
	if err != nil {
		t.Fatalf("GenerateID: %v", err)
	}
	ownerID, err := sandbox.GenerateSecretHex()
	if err != nil {
		t.Fatalf("GenerateSecretHex: %v", err)
	}
	creds, err := sandbox.GenerateCredentials()
	if err != nil {
		t.Fatalf("GenerateCredentials: %v", err)
	}

	instDir := f.layout.InstanceDir(id)
	for _, d := range []string{
		instDir,
		f.layout.DataDir(id),
		f.layout.LogsDir(id),
		f.layout.TmpDir(id),
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	inst := sandbox.Instance{
		SchemaVersion: sandbox.StateSchemaVersion,
		ID:            id,
		Name:          name,
		Engine:        "mysql",
		Version:       "8.4.13",
		EngineDir:     f.layout.DataDir(id), // Used by fakeDBHooks as --datadir target.
		Database:      "app",
		LCTN:          1,
		RAM:           "64M",
		Timezone:      "+00:00",
		BootTimeout:   "15s",
		Provenance:    sandbox.ProvenanceEmpty,
		OwnerID:       ownerID,
		CreatedAt:     time.Now().UTC(),
		UpdatedAt:     time.Now().UTC(),
	}
	if mutate != nil {
		mutate(&inst)
	}
	if err := sandbox.WriteInstance(f.layout.InstanceJSONPath(id), inst); err != nil {
		t.Fatalf("WriteInstance: %v", err)
	}
	if err := sandbox.WriteCredentials(f.layout.CredentialsPath(id), creds); err != nil {
		t.Fatalf("WriteCredentials: %v", err)
	}
	if err := sandbox.WriteOwnerID(f.layout.OwnerIDPath(id), ownerID); err != nil {
		t.Fatalf("WriteOwnerID: %v", err)
	}
	return inst
}

func (f *testFixture) newManager(extraEnv ...string) *Manager {
	env := []string{
		helperEnvVar + "=1",
		"DBBOX_TEST_CACHE_DIR=" + f.layout.CacheDir,
		"DBBOX_TEST_STATE_DIR=" + f.layout.StateDir,
		"DBBOX_TEST_RUNTIME_DIR=" + f.layout.RuntimeDir,
		"DBBOX_TEST_FAKEDB_BIN=" + f.fakeDBBin,
	}
	env = append(env, extraEnv...)
	hooks := &fakeDBHooks{
		fakeDBBin: f.fakeDBBin,
	}
	return &Manager{
		Layout:   f.layout,
		SelfCmd:  []string{"__supervise"},
		WatchCmd: []string{"__watch"},
		Hooks:    hooks,
		ExtraEnv: env,
	}
}

func stopInstanceCleanup(t *testing.T, mgr *Manager, inst sandbox.Instance, portNum int) {
	t.Helper()
	ilock, err := flock.Acquire(context.Background(), mgr.Layout.InstanceLockPath(inst.ID))
	if err == nil {
		_ = mgr.Stop(context.Background(), inst, StopOpts{Fast: true, Force: true, Timeout: 5 * time.Second})
		_ = ilock.Release()
	}
	if portNum > 0 {
		_ = mgr.ReleasePort(context.Background(), portNum, inst.ID)
	}
}

func waitUntil(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(25 * time.Millisecond)
	}
	return cond()
}

func parseEnvInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

// --- Test 2: Orphan-Kill Test (Mode A Ephemeral) ---

func TestOrphanKillEphemeral(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "ephem-kill", func(i *sandbox.Instance) {
		i.Ephemeral = true
	})

	readyFile := filepath.Join(t.TempDir(), "ready.json")
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	parentCmd := exec.Command(exe, "__ephemeral_parent", "--instance", inst.ID)
	parentCmd.Env = append(append([]string(nil), os.Environ()...),
		helperEnvVar+"=1",
		"DBBOX_TEST_CACHE_DIR="+fix.layout.CacheDir,
		"DBBOX_TEST_STATE_DIR="+fix.layout.StateDir,
		"DBBOX_TEST_RUNTIME_DIR="+fix.layout.RuntimeDir,
		"DBBOX_TEST_FAKEDB_BIN="+fix.fakeDBBin,
		"DBBOX_TEST_READY_FILE="+readyFile,
		"DBBOX_TEST_SHUTDOWN_GRACE_MS=1000",
	)
	if err := parentCmd.Start(); err != nil {
		t.Fatalf("start ephemeral parent helper: %v", err)
	}
	defer func() {
		if parentCmd.Process != nil {
			_ = parentCmd.Process.Kill()
			_ = parentCmd.Wait()
		}
	}()

	var readyInfo ephemeralReadyInfo
	ok := waitUntil(30*time.Second, func() bool {
		b, err := os.ReadFile(readyFile)
		if err != nil || len(b) == 0 {
			return false
		}
		return json.Unmarshal(b, &readyInfo) == nil && readyInfo.DBPID > 0
	})
	if !ok {
		t.Fatalf("timed out waiting for ephemeral helper ready file")
	}

	if !procinfo.IsAlive(readyInfo.DBPID, readyInfo.DBStartID) {
		t.Fatalf("expected fakedb PID %d to be alive before parent kill", readyInfo.DBPID)
	}
	if resp, err := fakeDBQuery(context.Background(), readyInfo.Port, "PING"); err != nil || !strings.HasPrefix(resp, "OK ") {
		t.Fatalf("expected fakedb PING OK on port %d, got resp=%q err=%v", readyInfo.Port, resp, err)
	}

	// Hard-kill parent helper without graceful signal.
	if err := parentCmd.Process.Kill(); err != nil {
		t.Fatalf("kill parent helper: %v", err)
	}
	_ = parentCmd.Wait()

	// Contained fakedb MUST terminate automatically within 2 seconds.
	died := waitUntil(30*time.Second, func() bool {
		return !procinfo.IsAlive(readyInfo.DBPID, readyInfo.DBStartID)
	})
	if !died {
		_ = forceKillPID(readyInfo.DBPID)
		t.Fatalf("orphan leak: fakedb PID %d remained alive >2s after hard-killing parent helper", readyInfo.DBPID)
	}
}

// --- Test 3: Mode B Lifecycle + bootDone Disarm + Authenticated IPC Stop ---

func TestModeBLifecycleAndBootDoneDisarm(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "modeb-shop", nil)
	reconcileFile := filepath.Join(t.TempDir(), "reconciled.txt")
	mgr := fix.newManager("DBBOX_TEST_RECONCILE_FILE=" + reconcileFile)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	rt, err := mgr.StartDetached(ctx, inst, 0)
	if err != nil {
		t.Fatalf("StartDetached failed: %v", err)
	}
	defer stopInstanceCleanup(t, mgr, inst, rt.Port)

	if rt.State != sandbox.StateRunning {
		t.Fatalf("expected StateRunning, got %q", rt.State)
	}
	if rt.Port < port.RangeStart || rt.Port > port.RangeEnd {
		t.Fatalf("allocated port %d outside [%d, %d]", rt.Port, port.RangeStart, port.RangeEnd)
	}
	if rt.DBPID <= 0 || rt.SupervisorPID <= 0 {
		t.Fatalf("expected positive DBPID and SupervisorPID, got db=%d sup=%d", rt.DBPID, rt.SupervisorPID)
	}

	// Verify IntentReconciler ran under instance.lock before boot.
	if _, err := os.Stat(reconcileFile); err != nil {
		t.Fatalf("expected ReconcileIntent hook to run before boot: %v", err)
	}

	// Verify bootstrap.sql was cleaned up and Bootstrapped was persisted.
	if _, err := os.Stat(filepath.Join(fix.layout.InstanceDir(inst.ID), "bootstrap.sql")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected bootstrap.sql to be removed after boot, stat err=%v", err)
	}
	reloadedInst, err := sandbox.ReadInstance(fix.layout.InstanceJSONPath(inst.ID))
	if err != nil || !reloadedInst.Bootstrapped {
		t.Fatalf("expected instance.json Bootstrapped=true, inst=%+v err=%v", reloadedInst, err)
	}

	// Verify runtime.json on disk matches running state.
	diskRT, err := sandbox.ReadRuntimeState(fix.layout.RuntimeJSONPath(inst.ID))
	if err != nil || diskRT.State != sandbox.StateRunning || diskRT.DBPID != rt.DBPID {
		t.Fatalf("unexpected disk runtime.json: %+v err=%v", diskRT, err)
	}

	// Verify bootDone disarm: StartDetached already closed cmd.Stdin right after
	// receiving ReadinessFrame; wait 350ms and confirm daemon & supervisor stay alive.
	time.Sleep(350 * time.Millisecond)
	if !procinfo.IsAlive(rt.DBPID, rt.DBStartID) {
		t.Fatalf("bootDone disarm failed: detached fakedb PID %d died after parent closed stdin", rt.DBPID)
	}
	if !procinfo.IsAlive(rt.SupervisorPID, rt.SupervisorStartID) {
		t.Fatalf("bootDone disarm failed: detached supervisor PID %d died after parent closed stdin", rt.SupervisorPID)
	}
	if resp, err := fakeDBQuery(ctx, rt.Port, "PING"); err != nil || !strings.HasPrefix(resp, "OK "+inst.OwnerID) {
		t.Fatalf("detached fakedb unresponsive after parent stdin close: resp=%q err=%v", resp, err)
	}

	// Verify IPC rejects wrong bearer token.
	wrongToken := ipcRequest{Action: "shutdown", Token: "00000000000000000000000000000000"}
	if resp, err := controlCall(ctx, rt.ControlNetwork, rt.ControlEndpoint, wrongToken); err != nil || resp.OK {
		t.Fatalf("expected control IPC to reject invalid bearer token, got %+v, %v", resp, err)
	}

	// Verify Status reports running.
	st, err := mgr.Status(ctx, reloadedInst)
	if err != nil || st.State != sandbox.StateRunning {
		t.Fatalf("Status expected running, got %+v err=%v", st, err)
	}

	// Verify authenticated IPC Stop under instance.lock + port release under Tier 1.
	ilock, err := flock.Acquire(ctx, fix.layout.InstanceLockPath(inst.ID))
	if err != nil {
		t.Fatalf("acquire instance.lock for Stop: %v", err)
	}
	if err := mgr.Stop(ctx, reloadedInst, StopOpts{Fast: false, Timeout: 10 * time.Second}); err != nil {
		_ = ilock.Release()
		t.Fatalf("Stop via authenticated IPC failed: %v", err)
	}
	if err := ilock.Release(); err != nil {
		t.Fatalf("release instance.lock: %v", err)
	}
	if err := mgr.ReleasePort(ctx, rt.Port, inst.ID); err != nil {
		t.Fatalf("ReleasePort failed: %v", err)
	}

	if procinfo.IsAlive(rt.DBPID, rt.DBStartID) {
		t.Fatalf("expected fakedb PID %d to be stopped after IPC Stop", rt.DBPID)
	}
	if procinfo.IsAlive(rt.SupervisorPID, rt.SupervisorStartID) {
		t.Fatalf("expected supervisor PID %d to exit after IPC Stop", rt.SupervisorPID)
	}

	stAfter, err := mgr.Status(ctx, reloadedInst)
	if err != nil || stAfter.State != sandbox.StateStopped {
		t.Fatalf("Status after Stop expected stopped, got %+v err=%v", stAfter, err)
	}

	portsReg, err := sandbox.ReadPortsRegistry(fix.layout.PortsPath())
	if err != nil {
		t.Fatalf("ReadPortsRegistry: %v", err)
	}
	if _, exists := portsReg.Ports[rt.Port]; exists {
		t.Fatalf("expected port %d to be freed from ports.json, still present: %+v", rt.Port, portsReg.Ports)
	}

	// Restart to verify per-boot init.sql cleanup and preferred-port preservation.
	rt2, err := mgr.StartDetached(ctx, reloadedInst, rt.Port)
	if err != nil {
		t.Fatalf("second StartDetached failed: %v", err)
	}
	defer stopInstanceCleanup(t, mgr, reloadedInst, rt2.Port)
	if rt2.Port != rt.Port {
		t.Fatalf("expected restart to preserve preferred port %d, got %d", rt.Port, rt2.Port)
	}
	if _, err := os.Stat(filepath.Join(fix.layout.InstanceDir(inst.ID), "init.sql")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected init.sql to be removed after restart, stat err=%v", err)
	}
}

// --- Test 4: Mid-Boot Cancel Pipe EOF ---

func TestMidBootCancelPipeEOF(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "slow-cancel", nil)
	pidFile := filepath.Join(t.TempDir(), "fakedb-pid.json")
	mgr := fix.newManager(
		"DBBOX_TEST_READY_DELAY_MS=8000",
		"DBBOX_TEST_PID_FILE="+pidFile,
	)

	bootCtx, cancelBoot := context.WithCancel(context.Background())
	defer cancelBoot()

	errCh := make(chan error, 1)
	go func() {
		_, err := mgr.StartDetached(bootCtx, inst, 0)
		errCh <- err
	}()

	// Wait until fakedb has actually spawned and is sleeping mid-boot.
	var spawned ephemeralReadyInfo
	ok := waitUntil(30*time.Second, func() bool {
		b, err := os.ReadFile(pidFile)
		if err != nil || len(b) == 0 {
			return false
		}
		return json.Unmarshal(b, &spawned) == nil && spawned.DBPID > 0
	})
	if !ok {
		cancelBoot()
		t.Fatalf("timed out waiting for slow fakedb to spawn mid-boot")
	}

	startCancel := time.Now()
	cancelBoot()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatalf("expected StartDetached to fail on mid-boot cancellation")
		}
	case <-time.After(6 * time.Second):
		t.Fatalf("StartDetached did not abort promptly on mid-boot cancel")
	}
	if elapsed := time.Since(startCancel); elapsed > 5*time.Second {
		t.Fatalf("mid-boot cancel took too long: %s", elapsed)
	}

	// Verify fakedb was killed cleanly.
	died := waitUntil(30*time.Second, func() bool {
		return !procinfo.IsAlive(spawned.DBPID, spawned.DBStartID)
	})
	if !died {
		_ = forceKillPID(spawned.DBPID)
		t.Fatalf("mid-boot cancel leaked fakedb PID %d", spawned.DBPID)
	}

	// Verify bootstrap.sql cleaned up, instance.lock released, and port freed.
	if _, err := os.Stat(filepath.Join(fix.layout.InstanceDir(inst.ID), "bootstrap.sql")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected bootstrap.sql cleaned up after mid-boot cancel, err=%v", err)
	}
	ilock, acquired, err := flock.TryAcquire(fix.layout.InstanceLockPath(inst.ID))
	if err != nil || !acquired {
		t.Fatalf("expected instance.lock released after mid-boot cancel (acquired=%v err=%v)", acquired, err)
	}
	_ = ilock.Release()

	portsReg, err := sandbox.ReadPortsRegistry(fix.layout.PortsPath())
	if err == nil {
		for p, res := range portsReg.Ports {
			if res.InstanceID == inst.ID {
				t.Fatalf("expected port %d to be freed after mid-boot cancel, still reserved: %+v", p, res)
			}
		}
	}
}

// --- Test 5: up <-> rm Ghost-Boot Guard ---

func TestGhostBootGuardConcurrentRemove(t *testing.T) {
	t.Run("deleted-before-start", func(t *testing.T) {
		fix := newTestFixture(t)
		inst := fix.createInstance(t, "ghost-pre", nil)
		spawnMarker := filepath.Join(t.TempDir(), "spawned.flag")
		mgr := fix.newManager("DBBOX_TEST_SPAWN_MARKER=" + spawnMarker)

		if err := os.Remove(fix.layout.InstanceJSONPath(inst.ID)); err != nil {
			t.Fatalf("remove instance.json: %v", err)
		}

		_, err := mgr.StartDetached(context.Background(), inst, 0)
		if err == nil {
			t.Fatalf("expected StartDetached to fail when instance.json is absent")
		}
		if _, stErr := os.Stat(spawnMarker); !errors.Is(stErr, os.ErrNotExist) {
			t.Fatalf("ghost-boot violation: fakedb was spawned despite missing instance.json")
		}
	})

	t.Run("deleted-while-waiting-for-instance-lock", func(t *testing.T) {
		fix := newTestFixture(t)
		inst := fix.createInstance(t, "ghost-race", nil)
		spawnMarker := filepath.Join(t.TempDir(), "spawned-race.flag")
		mgr := fix.newManager("DBBOX_TEST_SPAWN_MARKER=" + spawnMarker)

		// Hold instance.lock to force supervisor past Tier 1 port alloc and block on Tier 2.
		ilock, err := flock.Acquire(context.Background(), fix.layout.InstanceLockPath(inst.ID))
		if err != nil {
			t.Fatalf("acquire instance.lock: %v", err)
		}

		errCh := make(chan error, 1)
		go func() {
			_, serr := mgr.StartDetached(context.Background(), inst, 0)
			errCh <- serr
		}()

		// Wait until supervisor has reserved a port in ports.json (proving it reached Step 2).
		reserved := waitUntil(30*time.Second, func() bool {
			reg, rerr := sandbox.ReadPortsRegistry(fix.layout.PortsPath())
			if rerr != nil {
				return false
			}
			for _, res := range reg.Ports {
				if res.InstanceID == inst.ID {
					return true
				}
			}
			return false
		})
		if !reserved {
			_ = ilock.Release()
			t.Fatalf("timed out waiting for supervisor to reserve port before instance.lock")
		}

		// Simulate concurrent rm removing instance.json and releasing instance.lock.
		if err := os.Remove(fix.layout.InstanceJSONPath(inst.ID)); err != nil {
			_ = ilock.Release()
			t.Fatalf("remove instance.json: %v", err)
		}
		if err := ilock.Release(); err != nil {
			t.Fatalf("release instance.lock: %v", err)
		}

		select {
		case err := <-errCh:
			if err == nil {
				t.Fatalf("expected StartDetached to abort cleanly when instance.json removed under lock")
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("StartDetached hung after concurrent instance.json removal")
		}

		if _, stErr := os.Stat(spawnMarker); !errors.Is(stErr, os.ErrNotExist) {
			t.Fatalf("ghost-boot violation: fakedb was spawned after concurrent rm")
		}

		// Verify the port reserved in Step 1 was released back from ports.json.
		portsReg, err := sandbox.ReadPortsRegistry(fix.layout.PortsPath())
		if err != nil {
			t.Fatalf("ReadPortsRegistry: %v", err)
		}
		for p, res := range portsReg.Ports {
			if res.InstanceID == inst.ID {
				t.Fatalf("expected Step-1 reserved port %d to be released on ghost-boot abort", p)
			}
		}
	})
}

// --- Test 6: N = 8 Concurrent Cold Starts ---

func TestConcurrentColdStarts(t *testing.T) {
	const count = 8
	fix := newTestFixture(t)
	mgr := fix.newManager()

	instances := make([]sandbox.Instance, count)
	for i := 0; i < count; i++ {
		instances[i] = fix.createInstance(t, fmt.Sprintf("conc-%d", i), nil)
	}

	type result struct {
		inst sandbox.Instance
		rt   sandbox.RuntimeState
		err  error
	}
	results := make([]result, count)

	var wg sync.WaitGroup
	startGate := make(chan struct{})
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGate
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			rt, err := mgr.StartDetached(ctx, instances[idx], 0)
			results[idx] = result{inst: instances[idx], rt: rt, err: err}
		}(i)
	}
	close(startGate)
	wg.Wait()

	t.Cleanup(func() {
		for _, r := range results {
			if r.err == nil {
				stopInstanceCleanup(t, mgr, r.inst, r.rt.Port)
			}
		}
	})

	seenPorts := make(map[int]string, count)
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("instance %d (%s) StartDetached failed: %v", i, r.inst.Name, r.err)
		}
		if r.rt.Port < port.RangeStart || r.rt.Port > port.RangeEnd {
			t.Fatalf("instance %d got port %d outside [%d, %d]", i, r.rt.Port, port.RangeStart, port.RangeEnd)
		}
		if prev, dup := seenPorts[r.rt.Port]; dup {
			t.Fatalf("duplicate port %d assigned to both %s and %s", r.rt.Port, prev, r.inst.Name)
		}
		seenPorts[r.rt.Port] = r.inst.Name

		resp, err := fakeDBQuery(context.Background(), r.rt.Port, "PING")
		if err != nil || !strings.HasPrefix(resp, "OK "+r.inst.OwnerID) {
			t.Fatalf("instance %s on port %d PING mismatch: resp=%q err=%v", r.inst.Name, r.rt.Port, resp, err)
		}
	}
	if len(seenPorts) != count {
		t.Fatalf("expected %d distinct ports, got %d", count, len(seenPorts))
	}
}

// --- Test 7: Port-Bind Conflict Retry ---

func TestPortBindConflictRetry(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "bind-retry", nil)
	markerFile := filepath.Join(t.TempDir(), "conflict-once.marker")
	mgr := fix.newManager(
		"DBBOX_TEST_FAKEDB_MODE=bind-conflict-once",
		"DBBOX_TEST_MARKER_FILE="+markerFile,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	rt, err := mgr.StartDetached(ctx, inst, 0)
	if err != nil {
		t.Fatalf("StartDetached expected retry success on attempt 2, got error: %v", err)
	}
	defer stopInstanceCleanup(t, mgr, inst, rt.Port)

	failedPortBytes, err := os.ReadFile(markerFile)
	if err != nil {
		t.Fatalf("expected attempt-1 conflict marker file: %v", err)
	}
	failedPort, err := strconv.Atoi(strings.TrimSpace(string(failedPortBytes)))
	if err != nil || failedPort <= 0 {
		t.Fatalf("invalid failed port recorded in marker: %q", string(failedPortBytes))
	}
	if rt.Port == failedPort {
		t.Fatalf("expected retry to select a different port than conflicted port %d", failedPort)
	}

	portsReg, err := sandbox.ReadPortsRegistry(fix.layout.PortsPath())
	if err != nil {
		t.Fatalf("ReadPortsRegistry: %v", err)
	}
	if _, stillReserved := portsReg.Ports[failedPort]; stillReserved {
		t.Fatalf("conflicted attempt-1 port %d was not released from ports.json", failedPort)
	}
	if res, ok := portsReg.Ports[rt.Port]; !ok || res.InstanceID != inst.ID {
		t.Fatalf("expected retry port %d to be reserved for %s, got %+v", rt.Port, inst.ID, portsReg.Ports)
	}
}

// --- Test 8: Two-Tier Ownership Safety ---

func TestTwoTierOwnershipSafety(t *testing.T) {
	t.Run("refuses-benign-sleeper-with-and-without-force", func(t *testing.T) {
		fix := newTestFixture(t)
		inst := fix.createInstance(t, "foreign-pid", nil)
		mgr := fix.newManager()

		sleeperBin := copySelfBinary(t, fix.binDir, "benign-sleeper")
		readyFile := filepath.Join(t.TempDir(), "sleeper.pid")
		sleeperCmd := exec.Command(sleeperBin, "__sleeper", "--ready-file", readyFile)
		sleeperCmd.Env = append(append([]string(nil), os.Environ()...), helperEnvVar+"=1")
		if err := sleeperCmd.Start(); err != nil {
			t.Fatalf("start benign sleeper: %v", err)
		}
		defer func() {
			if sleeperCmd.Process != nil {
				_ = sleeperCmd.Process.Kill()
				_ = sleeperCmd.Wait()
			}
		}()

		if !waitUntil(30*time.Second, func() bool {
			_, err := os.Stat(readyFile)
			return err == nil
		}) {
			t.Fatalf("benign sleeper did not start")
		}

		sleeperPID := sleeperCmd.Process.Pid
		sleeperInfo, err := procinfo.Inspect(sleeperPID)
		if err != nil || !sleeperInfo.Alive {
			t.Fatalf("inspect benign sleeper failed: info=%+v err=%v", sleeperInfo, err)
		}

		// Point runtime.json at the benign sleeper (supervisor dead).
		forgedRT := sandbox.RuntimeState{
			SchemaVersion: sandbox.StateSchemaVersion,
			State:         sandbox.StateRunning,
			Host:          "127.0.0.1",
			Port:          23199,
			DBPID:         sleeperPID,
			DBStartID:     sleeperInfo.StartID,
			DataDir:       fix.layout.DataDir(inst.ID),
			StartedAt:     time.Now().UTC(),
		}
		if err := sandbox.WriteRuntimeState(fix.layout.RuntimeJSONPath(inst.ID), forgedRT); err != nil {
			t.Fatalf("WriteRuntimeState: %v", err)
		}

		// Non-forced Stop MUST refuse with ExitRefusal (3) and leave sleeper alive.
		err = mgr.Stop(context.Background(), inst, StopOpts{Force: false, Timeout: 3 * time.Second})
		if sandbox.ExitCode(err) != sandbox.ExitRefusal {
			t.Fatalf("non-forced Stop on benign sleeper: got err=%v (exit %d), want ExitRefusal (%d)", err, sandbox.ExitCode(err), sandbox.ExitRefusal)
		}
		if !procinfo.IsAlive(sleeperPID, sleeperInfo.StartID) {
			t.Fatalf("non-forced Stop killed benign sleeper PID %d", sleeperPID)
		}

		// Forced Stop MUST ALSO refuse with ExitRefusal (3) and leave sleeper alive.
		err = mgr.Stop(context.Background(), inst, StopOpts{Force: true, Timeout: 3 * time.Second})
		if sandbox.ExitCode(err) != sandbox.ExitRefusal {
			t.Fatalf("forced Stop on benign sleeper: got err=%v (exit %d), want ExitRefusal (%d)", err, sandbox.ExitCode(err), sandbox.ExitRefusal)
		}
		if !procinfo.IsAlive(sleeperPID, sleeperInfo.StartID) {
			t.Fatalf("forced Stop killed benign sleeper PID %d", sleeperPID)
		}
	})

	t.Run("force-kills-verified-hung-fakedb", func(t *testing.T) {
		fix := newTestFixture(t)
		inst := fix.createInstance(t, "hung-db", nil)
		mgr := fix.newManager()

		// Pick a free port for the standalone hung fakedb.
		reg := sandbox.PortsRegistry{SchemaVersion: sandbox.StateSchemaVersion, Ports: map[int]sandbox.PortReservation{}}
		allocRes, err := port.Allocate(&reg, fix.layout, port.AllocateRequest{InstanceID: inst.ID})
		if err != nil {
			t.Fatalf("allocate port for hung fakedb: %v", err)
		}
		hungPort := allocRes.Port

		hungCmd := exec.Command(
			fix.fakeDBBin,
			"__fakedb",
			fmt.Sprintf("--port=%d", hungPort),
			fmt.Sprintf("--datadir=%s", fix.layout.DataDir(inst.ID)),
			fmt.Sprintf("--owner-id=%s", inst.OwnerID),
			"--mode=hang-shutdown",
		)
		hungCmd.Env = append(append([]string(nil), os.Environ()...), helperEnvVar+"=1")
		if err := hungCmd.Start(); err != nil {
			t.Fatalf("start hung fakedb: %v", err)
		}
		go func() { _ = hungCmd.Wait() }()
		defer func() {
			if hungCmd.Process != nil {
				_ = hungCmd.Process.Kill()
			}
		}()

		// Wait until hung fakedb is listening and answering PING.
		if !waitUntil(30*time.Second, func() bool {
			resp, qerr := fakeDBQuery(context.Background(), hungPort, "PING")
			return qerr == nil && strings.HasPrefix(resp, "OK "+inst.OwnerID)
		}) {
			t.Fatalf("hung fakedb never started listening on port %d", hungPort)
		}

		hungPID := hungCmd.Process.Pid
		hungInfo, err := procinfo.Inspect(hungPID)
		if err != nil || !hungInfo.Alive {
			t.Fatalf("inspect hung fakedb: info=%+v err=%v", hungInfo, err)
		}

		rt := sandbox.RuntimeState{
			SchemaVersion: sandbox.StateSchemaVersion,
			State:         sandbox.StateRunning,
			Host:          "127.0.0.1",
			Port:          hungPort,
			DBPID:         hungPID,
			DBStartID:     hungInfo.StartID,
			DataDir:       fix.layout.DataDir(inst.ID),
			StartedAt:     time.Now().UTC(),
		}
		if err := sandbox.WriteRuntimeState(fix.layout.RuntimeJSONPath(inst.ID), rt); err != nil {
			t.Fatalf("WriteRuntimeState: %v", err)
		}

		// Non-forced Stop should time out without killing the wedged daemon.
		if err := mgr.Stop(context.Background(), inst, StopOpts{Force: false, Timeout: 400 * time.Millisecond}); err == nil {
			t.Fatalf("expected non-forced Stop on hung fakedb to time out")
		}
		if !procinfo.IsAlive(hungPID, hungInfo.StartID) {
			t.Fatalf("non-forced Stop unexpectedly killed hung fakedb")
		}

		// Forced Stop MUST pass Tier-2 verification and terminate the hung fakedb.
		if err := mgr.Stop(context.Background(), inst, StopOpts{Force: true, Timeout: 5 * time.Second}); err != nil {
			t.Fatalf("forced Stop on verified hung fakedb failed: %v", err)
		}
		if procinfo.IsAlive(hungPID, hungInfo.StartID) {
			t.Fatalf("expected forced Stop to terminate verified hung fakedb PID %d", hungPID)
		}
		afterRT, err := sandbox.ReadRuntimeState(fix.layout.RuntimeJSONPath(inst.ID))
		if err != nil || afterRT.State != sandbox.StateStopped {
			t.Fatalf("expected runtime.json StateStopped after forced Stop, got %+v err=%v", afterRT, err)
		}
	})
}

// --- Additional Lifecycle Tests: TTL, Idle-TTL, Unexpected Crash ---

func TestAutonomousTTLIdleTTLAndCrash(t *testing.T) {
	t.Run("wall-clock-ttl", func(t *testing.T) {
		fix := newTestFixture(t)
		inst := fix.createInstance(t, "ttl-auto", func(i *sandbox.Instance) {
			i.TTL = "350ms"
		})
		mgr := fix.newManager()

		rt, err := mgr.StartDetached(context.Background(), inst, 0)
		if err != nil {
			t.Fatalf("StartDetached with TTL: %v", err)
		}
		defer stopInstanceCleanup(t, mgr, inst, rt.Port)

		if rt.ExpiresAt == nil {
			t.Fatalf("expected RuntimeState.ExpiresAt to be populated for TTL")
		}

		stopped := waitUntil(30*time.Second, func() bool {
			return !procinfo.IsAlive(rt.DBPID, rt.DBStartID) && !procinfo.IsAlive(rt.SupervisorPID, rt.SupervisorStartID)
		})
		if !stopped {
			t.Fatalf("TTL-expired sandbox did not stop automatically")
		}

		diskRT, err := sandbox.ReadRuntimeState(fix.layout.RuntimeJSONPath(inst.ID))
		if err != nil || diskRT.State != sandbox.StateStopped {
			t.Fatalf("expected runtime.json StateStopped after TTL, got %+v err=%v", diskRT, err)
		}
		portsReg, err := sandbox.ReadPortsRegistry(fix.layout.PortsPath())
		if err == nil {
			if _, exists := portsReg.Ports[rt.Port]; exists {
				t.Fatalf("expected TTL shutdown to free port %d from ports.json", rt.Port)
			}
		}
	})

	t.Run("idle-ttl", func(t *testing.T) {
		fix := newTestFixture(t)
		inst := fix.createInstance(t, "idle-auto", func(i *sandbox.Instance) {
			i.IdleTTL = "200ms"
		})
		mgr := fix.newManager("DBBOX_TEST_IDLE_POLL_MS=60")

		rt, err := mgr.StartDetached(context.Background(), inst, 0)
		if err != nil {
			t.Fatalf("StartDetached with IdleTTL: %v", err)
		}
		defer stopInstanceCleanup(t, mgr, inst, rt.Port)

		stopped := waitUntil(30*time.Second, func() bool {
			return !procinfo.IsAlive(rt.DBPID, rt.DBStartID) && !procinfo.IsAlive(rt.SupervisorPID, rt.SupervisorStartID)
		})
		if !stopped {
			t.Fatalf("idle-TTL sandbox did not shut down automatically")
		}

		diskRT, err := sandbox.ReadRuntimeState(fix.layout.RuntimeJSONPath(inst.ID))
		if err != nil || diskRT.State != sandbox.StateStopped {
			t.Fatalf("expected runtime.json StateStopped after idle-TTL, got %+v err=%v", diskRT, err)
		}
	})

	t.Run("unexpected-daemon-crash", func(t *testing.T) {
		fix := newTestFixture(t)
		inst := fix.createInstance(t, "crash-watch", nil)
		mgr := fix.newManager("DBBOX_TEST_CRASH_AFTER_MS=300")

		rt, err := mgr.StartDetached(context.Background(), inst, 0)
		if err != nil {
			t.Fatalf("StartDetached for crash test: %v", err)
		}
		defer stopInstanceCleanup(t, mgr, inst, rt.Port)

		crashed := waitUntil(30*time.Second, func() bool {
			cur, rerr := sandbox.ReadRuntimeState(fix.layout.RuntimeJSONPath(inst.ID))
			return rerr == nil && cur.State == sandbox.StateCrashed && !procinfo.IsAlive(rt.SupervisorPID, rt.SupervisorStartID)
		})
		if !crashed {
			t.Fatalf("supervisor did not record crashed state after unexpected daemon exit")
		}

		st, err := mgr.Status(context.Background(), inst)
		if err != nil || st.State != sandbox.StateCrashed {
			t.Fatalf("Status expected crashed, got %+v err=%v", st, err)
		}
		if want := "2026-12-26T00:00:00Z [ERROR] simulated fatal InnoDB crash"; st.LastCrashSummary != want {
			t.Fatalf("crash summary %q, want %q", st.LastCrashSummary, want)
		}

		portsReg, err := sandbox.ReadPortsRegistry(fix.layout.PortsPath())
		if err == nil {
			if _, exists := portsReg.Ports[rt.Port]; exists {
				t.Fatalf("expected crash cleanup to free port %d from ports.json", rt.Port)
			}
		}
	})
}

func TestIdleTTLTrackerEdgeCases(t *testing.T) {
	base := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	idleTTL := 60 * time.Second

	var tr idleTTLTracker
	// Initial baseline at t=0.
	if tr.observe(idleSample{threads: 1, questions: 100, at: base}, idleTTL) {
		t.Fatalf("baseline sample must not expire immediately")
	}
	// Idle for 30s (deltaQ == 1).
	if tr.observe(idleSample{threads: 1, questions: 101, at: base.Add(30 * time.Second)}, idleTTL) {
		t.Fatalf("should not expire after only 30s")
	}

	// Transient poll error at t=45s must reset BOTH idleSince AND haveBaseline.
	if tr.observe(idleSample{at: base.Add(45 * time.Second), err: errors.New("temporary timeout")}, idleTTL) {
		t.Fatalf("error sample must not expire")
	}
	if tr.haveBaseline || !tr.idleSince.IsZero() {
		t.Fatalf("expected error sample to reset haveBaseline and idleSince, got %+v", tr)
	}

	// Recovery sample at t=90s only re-establishes baseline (never counts error window as idle!).
	if tr.observe(idleSample{threads: 1, questions: 102, at: base.Add(90 * time.Second)}, idleTTL) {
		t.Fatalf("recovery sample after error must not count error window as idle")
	}
	if !tr.haveBaseline || !tr.idleSince.IsZero() {
		t.Fatalf("expected recovery sample to set baseline only, got %+v", tr)
	}

	// Negative deltaQ (e.g. FLUSH STATUS / counter reset) at t=120s must reset idleSince.
	if tr.observe(idleSample{threads: 1, questions: 5, at: base.Add(120 * time.Second)}, idleTTL) {
		t.Fatalf("negative deltaQ must not trigger idle expiration")
	}
	if !tr.idleSince.IsZero() {
		t.Fatalf("expected negative deltaQ to clear idleSince, got %+v", tr)
	}

	// Now steady idle from t=120s -> t=150s -> t=180s MUST expire at t=180s.
	if tr.observe(idleSample{threads: 1, questions: 6, at: base.Add(150 * time.Second)}, idleTTL) {
		t.Fatalf("should not expire after 30s idle")
	}
	if !tr.observe(idleSample{threads: 1, questions: 7, at: base.Add(180 * time.Second)}, idleTTL) {
		t.Fatalf("expected idle-TTL expiry after 60s continuous idle")
	}
}

func TestControlServerCloseUnblocksPendingShutdown(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "ipc-close", nil)
	mgr := fix.newManager()

	srv, err := mgr.startControlServer(inst.ID)
	if err != nil {
		t.Fatalf("startControlServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	respCh := make(chan ipcResponse, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		resp, err := controlCall(ctx, srv.network, srv.endpoint, ipcRequest{Action: "shutdown", Token: srv.token})
		if err != nil {
			resp.Error = err.Error()
		}
		respCh <- resp
	}()

	// Wait until handleConn enqueues the shutdown request and blocks awaiting replyCh.
	select {
	case <-srv.shutdownCh:
		// Intentionally do NOT reply on req.replyCh; close server instead!
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for shutdown request to reach controlServer")
	}

	_ = srv.Close()

	select {
	case resp := <-respCh:
		if resp.OK || !strings.Contains(resp.Error, "shutting down") {
			t.Fatalf("expected clean 'supervisor shutting down' error, got %+v", resp)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("handleConn blocked indefinitely after controlServer.Close()")
	}
}

func TestCrossSupervisorPortReleaseGuard(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "port-guard", nil)
	mgr := fix.newManager()

	allocRes, err := mgr.allocatePortTier1(context.Background(), port.AllocateRequest{
		InstanceID:    inst.ID,
		InstanceName:  inst.Name,
		SupervisorPID: 11111,
	})
	if err != nil {
		t.Fatalf("allocatePortTier1: %v", err)
	}

	// A different supervisor PID must NOT be able to release supervisor 11111's port.
	if err := mgr.releasePortForSupervisor(context.Background(), allocRes.Port, inst.ID, 22222); err != nil {
		t.Fatalf("releasePortForSupervisor(other): %v", err)
	}
	reg, err := sandbox.ReadPortsRegistry(fix.layout.PortsPath())
	if err != nil {
		t.Fatalf("ReadPortsRegistry: %v", err)
	}
	if _, stillPresent := reg.Ports[allocRes.Port]; !stillPresent {
		t.Fatalf("different supervisor PID 22222 deleted supervisor 11111's reservation on port %d", allocRes.Port)
	}

	// The owning supervisor PID releases it cleanly.
	if err := mgr.releasePortForSupervisor(context.Background(), allocRes.Port, inst.ID, 11111); err != nil {
		t.Fatalf("releasePortForSupervisor(owner): %v", err)
	}
	reg, err = sandbox.ReadPortsRegistry(fix.layout.PortsPath())
	if err != nil {
		t.Fatalf("ReadPortsRegistry: %v", err)
	}
	if _, stillPresent := reg.Ports[allocRes.Port]; stillPresent {
		t.Fatalf("owning supervisor PID 11111 failed to release port %d", allocRes.Port)
	}
}

func TestAutonomousShutdownDoesNotRecreateDeletedInstance(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "ttl-removed", func(i *sandbox.Instance) {
		i.TTL = "350ms"
	})
	mgr := fix.newManager()

	rt, err := mgr.StartDetached(context.Background(), inst, 0)
	if err != nil {
		t.Fatalf("StartDetached: %v", err)
	}
	defer stopInstanceCleanup(t, mgr, inst, rt.Port)

	// Simulate concurrent rm removing instance.json and runtime.json while TTL is running.
	if err := os.Remove(fix.layout.InstanceJSONPath(inst.ID)); err != nil {
		t.Fatalf("remove instance.json: %v", err)
	}
	if err := os.Remove(fix.layout.RuntimeJSONPath(inst.ID)); err != nil {
		t.Fatalf("remove runtime.json: %v", err)
	}

	stopped := waitUntil(30*time.Second, func() bool {
		return !procinfo.IsAlive(rt.DBPID, rt.DBStartID) && !procinfo.IsAlive(rt.SupervisorPID, rt.SupervisorStartID)
	})
	if !stopped {
		t.Fatalf("TTL-expired supervisor did not exit after instance.json removal")
	}

	// runtime.json MUST NOT have been recreated after instance.json was removed.
	if _, err := os.Stat(fix.layout.RuntimeJSONPath(inst.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected runtime.json to stay absent after concurrent instance removal, stat err=%v", err)
	}
	portsReg, err := sandbox.ReadPortsRegistry(fix.layout.PortsPath())
	if err == nil {
		if _, exists := portsReg.Ports[rt.Port]; exists {
			t.Fatalf("expected port %d to be freed after TTL exit", rt.Port)
		}
	}
}

func TestEphemeralDirectDeletesInstanceDir(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "ephem-clean", func(i *sandbox.Instance) {
		i.Ephemeral = true
	})
	mgr := fix.newManager()

	var seenPort int
	err := mgr.RunEphemeral(context.Background(), inst, func(rt sandbox.RuntimeState) error {
		seenPort = rt.Port
		resp, qerr := fakeDBQuery(context.Background(), rt.Port, "PING")
		if qerr != nil || !strings.HasPrefix(resp, "OK "+inst.OwnerID) {
			return fmt.Errorf("unexpected PING resp=%q err=%v", resp, qerr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunEphemeral: %v", err)
	}

	if _, err := os.Stat(fix.layout.InstanceDir(inst.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ephemeral instance dir to be removed on RunEphemeral exit, stat err=%v", err)
	}
	portsReg, err := sandbox.ReadPortsRegistry(fix.layout.PortsPath())
	if err == nil {
		if _, exists := portsReg.Ports[seenPort]; exists {
			t.Fatalf("expected port %d to be released after RunEphemeral exit", seenPort)
		}
	}
}

func TestOwnerOnlyLogsAndSymlinkRejection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("covered by Windows DACL and reparse-point test in supervisor_windows_test.go")
	}
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "unix-log-perms", nil)

	target := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	symLog := fix.layout.ErrorLogPath(inst.ID)
	if err := os.Symlink(target, symLog); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := openOwnerOnlyAppendLog(symLog); err == nil {
		t.Fatalf("expected openOwnerOnlyAppendLog to reject symlink log path")
	}
}
