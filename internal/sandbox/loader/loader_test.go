package loader

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

const (
	helperEnvKey  = "GO_WANT_HELPER_PROCESS"
	helperModeKey = "DBBOX_LOADER_MOCK_MODE"
	helperOutKey  = "DBBOX_LOADER_MOCK_RECORD"
)

type mockClientRecord struct {
	Args              []string `json:"args"`
	DefaultsFile      string   `json:"defaults_file"`
	DefaultsBody      string   `json:"defaults_body"`
	DefaultsPermError string   `json:"defaults_perm_error,omitempty"`
	TestLoginFile     string   `json:"test_login_file"`
	LeakedEnvKeys     []string `json:"leaked_env_keys"`
	StdinBytes        int      `json:"stdin_bytes"`
	StdinPreview      string   `json:"stdin_preview"`
	DefaultsExists    bool     `json:"defaults_exists"`
}

func TestMain(m *testing.M) {
	if os.Getenv(helperEnvKey) == "1" {
		os.Exit(runMockClientHelper())
	}
	os.Exit(m.Run())
}

func runMockClientHelper() int {
	mode := os.Getenv(helperModeKey)
	recordPath := os.Getenv(helperOutKey)

	rec := mockClientRecord{
		Args:          os.Args[1:],
		TestLoginFile: os.Getenv("MYSQL_TEST_LOGIN_FILE"),
	}
	if len(os.Args) >= 2 && strings.HasPrefix(os.Args[1], "--defaults-file=") {
		rec.DefaultsFile = strings.TrimPrefix(os.Args[1], "--defaults-file=")
		if data, err := os.ReadFile(rec.DefaultsFile); err == nil {
			rec.DefaultsExists = true
			rec.DefaultsBody = string(data)
		}
		if err := verifyOwnerOnlyFilePermissions(rec.DefaultsFile); err != nil {
			rec.DefaultsPermError = err.Error()
		}
	}

	for _, entry := range os.Environ() {
		key := entry
		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			key = entry[:idx]
		}
		upper := strings.ToUpper(key)
		if upper == "MYSQL_TEST_LOGIN_FILE" {
			continue
		}
		if strings.HasPrefix(upper, "MYSQL_") || strings.HasPrefix(upper, "MARIADB_") || strings.HasPrefix(upper, "LIBMYSQL_") {
			rec.LeakedEnvKeys = append(rec.LeakedEnvKeys, key)
		}
	}

	writeRecord := func() {
		if recordPath == "" {
			return
		}
		if b, err := json.Marshal(rec); err == nil {
			_ = os.WriteFile(recordPath, b, 0o600)
		}
	}

	switch mode {
	case "early-sql-error":
		_, _ = fmt.Fprintln(os.Stderr, "ERROR 1062 (23000) at line 42: Duplicate entry 'secret@real.com' for key 'email'")
		writeRecord()
		return 1

	case "stderr":
		_, _ = io.Copy(io.Discard, os.Stdin)
		_, _ = fmt.Fprintln(os.Stderr, os.Getenv("DBBOX_LOADER_MOCK_STDERR"))
		return 1

	case "noisy-stdout-stderr":
		chunk := strings.Repeat("out-line-0123456789abcdef\n", 3000)
		_, _ = io.WriteString(os.Stdout, chunk)
		_, _ = io.WriteString(os.Stderr, strings.Repeat("mysql: [Warning] noisy warning line\n", 2000))
		data, _ := io.ReadAll(os.Stdin)
		rec.StdinBytes = len(data)
		writeRecord()
		return 0

	case "slow-reader":
		// Read stdin slowly so cancelCmd() interrupts the client on truncated gzip.
		buf := make([]byte, 4096)
		for {
			n, err := os.Stdin.Read(buf)
			rec.StdinBytes += n
			if err != nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		writeRecord()
		return 0

	default:
		data, _ := io.ReadAll(os.Stdin)
		rec.StdinBytes = len(data)
		if len(data) > 512 {
			rec.StdinPreview = string(data[:512])
		} else {
			rec.StdinPreview = string(data)
		}
		writeRecord()
		return 0
	}
}

func mockBinaryPath(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	return exe
}

func assertNoTempCNFLeft(t *testing.T, tmpDir string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(tmpDir, "load-*.cnf"))
	if err != nil {
		t.Fatalf("glob failed: %v", err)
	}
	if len(matches) != 0 {
		t.Fatalf("temporary .cnf files were not removed: %v", matches)
	}
}

// waitingReader returns text, then calls cancel and waits, like standard input
// when a person types or the program in front of the pipe has not ended.
type waitingReader struct {
	text   io.Reader
	cancel func()
	end    chan struct{}
}

func (w *waitingReader) Read(p []byte) (int, error) {
	if n, err := w.text.Read(p); err == nil {
		return n, nil
	}
	w.cancel()
	<-w.end
	return 0, io.EOF
}

func TestExecuteClientLoad_CancelWhileTheInputWaits(t *testing.T) {
	t.Setenv(helperEnvKey, "1")
	t.Setenv(helperModeKey, "ok")
	for name, before := range map[string]string{
		"nothing_read_yet":  "",
		"in_a_statement":    "CREATE TABLE a (i int);\nCREATE TABLE b (",
		"between_two_lines": strings.Repeat("SELECT 1;\n", 50_000),
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			input := &waitingReader{text: strings.NewReader(before), cancel: cancel, end: make(chan struct{})}
			defer close(input.end)
			tmp := t.TempDir()
			done := make(chan error, 1)
			go func() {
				_, err := ExecuteClientLoad(ctx, ClientLoadRequest{
					ClientBinary: mockBinaryPath(t), EngineFamily: "mysql", Port: 23102, User: "dbbox_rw", Password: "x",
					Database: "app", TmpDir: filepath.Join(tmp, "tmp"), DumpPath: "-", Stdin: input,
					SanitizeOptions: DefaultSanitizeOptions("app"),
				})
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "load canceled") {
					t.Errorf("want the error of a cancelled load, got %v", err)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the load still waits for input after it was cancelled")
			}
		})
	}
}

func TestExecuteClientLoad_ArgvEnvScrubbingPermsAndTransportFlags(t *testing.T) {
	t.Setenv(helperEnvKey, "1")
	t.Setenv(helperModeKey, "ok")
	t.Setenv("MYSQL_PWD", "ambient-secret-must-be-scrubbed")
	t.Setenv("MYSQL_HOST", "evil.example.com")
	t.Setenv("MARIADB_HOME", "/tmp/evil-mariadb")

	tmp := t.TempDir()
	dumpPath := filepath.Join(tmp, "dump.sql")
	if err := os.WriteFile(dumpPath, []byte("CREATE TABLE t (id INT);\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("mysql_tcp", func(t *testing.T) {
		recPath := filepath.Join(tmp, "rec-mysql-tcp.json")
		t.Setenv(helperOutKey, recPath)
		workTmp := filepath.Join(tmp, "tmp-mysql-tcp")
		logPath := filepath.Join(tmp, "logs", "mysql-tcp.log")

		l := New(nil)
		res, err := l.Load(context.Background(), ClientLoadRequest{
			ClientBinary:    mockBinaryPath(t),
			EngineFamily:    "mysql",
			Host:            "127.0.0.1",
			Port:            23102,
			User:            "dbbox_rw",
			Password:        "0123456789abcdef0123456789abcdef",
			Database:        "app",
			TmpDir:          workTmp,
			LogFilePath:     logPath,
			DumpPath:        dumpPath,
			SanitizeOptions: DefaultSanitizeOptions("app"),
		})
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if res.SanitizeStats.BytesIn == 0 {
			t.Fatalf("expected non-zero BytesIn")
		}
		assertNoTempCNFLeft(t, workTmp)

		// Verify owner-only permissions (protected DACL on Windows / 0600 on Unix) on load.log.
		if err := verifyOwnerOnlyFilePermissions(logPath); err != nil {
			t.Fatalf("load.log permission check failed: %v", err)
		}

		raw, err := os.ReadFile(recPath)
		if err != nil {
			t.Fatalf("failed reading mock record: %v", err)
		}
		var rec mockClientRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatalf("unmarshal record: %v", err)
		}

		// argv[1] MUST be --defaults-file=<cnfPath>.
		if len(rec.Args) == 0 || !strings.HasPrefix(rec.Args[0], "--defaults-file=") {
			t.Fatalf("argv[1] = %v, want --defaults-file=...", rec.Args)
		}
		if rec.DefaultsPermError != "" {
			t.Fatalf("temp .cnf permission check failed inside child: %s", rec.DefaultsPermError)
		}
		if !rec.DefaultsExists || !strings.Contains(rec.DefaultsBody, `user="dbbox_rw"`) || !strings.Contains(rec.DefaultsBody, `0123456789abcdef0123456789abcdef`) {
			t.Fatalf("defaults file missing credentials: exists=%v body=%q", rec.DefaultsExists, rec.DefaultsBody)
		}
		// MYSQL_TEST_LOGIN_FILE MUST block ~/.mylogin.cnf.
		wantLoginFile := filepath.Join(workTmp, "no-login.cnf")
		if rec.TestLoginFile != wantLoginFile {
			t.Fatalf("MYSQL_TEST_LOGIN_FILE = %q, want %q", rec.TestLoginFile, wantLoginFile)
		}
		// All other MYSQL_* / MARIADB_* env vars MUST be scrubbed.
		if len(rec.LeakedEnvKeys) != 0 {
			t.Fatalf("leaked MYSQL_*/MARIADB_* env vars into child: %v", rec.LeakedEnvKeys)
		}
		hasFlag := func(want string) bool {
			for _, a := range rec.Args {
				if a == want {
					return true
				}
			}
			return false
		}
		for _, want := range []string{
			"--binary-mode",
			"--local-infile=0",
			"--max-allowed-packet=512M",
			"--default-character-set=utf8mb4",
			"--user=dbbox_rw",
			"--protocol=TCP",
			"--host=127.0.0.1",
			"--port=23102",
			"--ssl-mode=REQUIRED",
			"app",
		} {
			if !hasFlag(want) {
				t.Fatalf("missing flag %q in args: %v", want, rec.Args)
			}
		}
		if hasFlag("--binary-mode=1") {
			t.Fatalf("must never pass --binary-mode=1: %v", rec.Args)
		}
		for _, a := range rec.Args {
			if strings.Contains(a, "0123456789abcdef") {
				t.Fatalf("password leaked into argv: %v", rec.Args)
			}
		}
	})

	t.Run("mysql_unix_socket_omits_ssl_mode_and_tcp", func(t *testing.T) {
		recPath := filepath.Join(tmp, "rec-mysql-sock.json")
		t.Setenv(helperOutKey, recPath)
		workTmp := filepath.Join(tmp, "tmp-mysql-sock")
		logPath := filepath.Join(tmp, "logs", "mysql-sock.log")

		_, err := ExecuteClientLoad(context.Background(), ClientLoadRequest{
			ClientBinary:    mockBinaryPath(t),
			EngineFamily:    "mysql",
			Socket:          "/tmp/dbbox/s/k7x9m2qp.sock",
			User:            "dbbox_rw",
			Password:        "abcdef0123456789abcdef0123456789",
			Database:        "app",
			TmpDir:          workTmp,
			LogFilePath:     logPath,
			DumpPath:        dumpPath,
			SanitizeOptions: SanitizeOptions{TargetDB: "app"},
		})
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		assertNoTempCNFLeft(t, workTmp)

		raw, err := os.ReadFile(recPath)
		if err != nil {
			t.Fatal(err)
		}
		var rec mockClientRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		joined := strings.Join(rec.Args, " ")
		if !strings.Contains(joined, "--socket=/tmp/dbbox/s/k7x9m2qp.sock") {
			t.Fatalf("missing --socket flag: %v", rec.Args)
		}
		if strings.Contains(joined, "--ssl-mode=REQUIRED") || strings.Contains(joined, "--protocol=TCP") {
			t.Fatalf("Unix socket invocation must omit --ssl-mode=REQUIRED and --protocol=TCP: %v", rec.Args)
		}
	})

	t.Run("mariadb_tcp_with_sandbox_flag_and_gzip", func(t *testing.T) {
		recPath := filepath.Join(tmp, "rec-mariadb.json")
		t.Setenv(helperOutKey, recPath)
		workTmp := filepath.Join(tmp, "tmp-mariadb")
		logPath := filepath.Join(tmp, "logs", "mariadb.log")

		gzPath := filepath.Join(tmp, "dump.sql.gz")
		var gzBuf bytes.Buffer
		gzw := gzip.NewWriter(&gzBuf)
		_, _ = gzw.Write([]byte("/*!999999\\- enable the sandbox mode */\nCREATE TABLE g (id INT);\n"))
		_ = gzw.Close()
		if err := os.WriteFile(gzPath, gzBuf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := ExecuteClientLoad(context.Background(), ClientLoadRequest{
			ClientBinary:       mockBinaryPath(t),
			EngineFamily:       "mariadb",
			Host:               "127.0.0.1",
			Port:               23105,
			User:               "dbbox_rw",
			Password:           "fedcba9876543210fedcba9876543210",
			Database:           "app",
			TmpDir:             workTmp,
			LogFilePath:        logPath,
			DumpPath:           gzPath,
			SanitizeOptions:    DefaultSanitizeOptions("app"),
			MariaDBSandboxFlag: true,
		})
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if !res.SanitizeStats.StrippedMariaDBSandboxHeader {
			t.Fatalf("expected MariaDB line-1 sandbox header stripped")
		}
		assertNoTempCNFLeft(t, workTmp)

		raw, err := os.ReadFile(recPath)
		if err != nil {
			t.Fatal(err)
		}
		var rec mockClientRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		joined := strings.Join(rec.Args, " ")
		if !strings.Contains(joined, "--sandbox") {
			t.Fatalf("expected --sandbox flag for MariaDB: %v", rec.Args)
		}
		if strings.Contains(joined, "--ssl-mode=REQUIRED") {
			t.Fatalf("MariaDB must omit MySQL --ssl-mode=REQUIRED: %v", rec.Args)
		}
		if !strings.Contains(rec.StdinPreview, "CREATE TABLE g (id INT);") || strings.Contains(rec.StdinPreview, "999999") {
			t.Fatalf("unexpected sanitized stream: %q", rec.StdinPreview)
		}
	})

	t.Run("noisy_stdout_stderr_concurrent_drain_no_deadlock", func(t *testing.T) {
		t.Setenv(helperModeKey, "noisy-stdout-stderr")
		recPath := filepath.Join(tmp, "rec-noisy.json")
		t.Setenv(helperOutKey, recPath)
		workTmp := filepath.Join(tmp, "tmp-noisy")
		logPath := filepath.Join(tmp, "logs", "noisy.log")

		_, err := ExecuteClientLoad(context.Background(), ClientLoadRequest{
			ClientBinary:    mockBinaryPath(t),
			EngineFamily:    "mysql",
			Host:            "127.0.0.1",
			Port:            23106,
			User:            "dbbox_rw",
			Password:        "0123456789abcdef0123456789abcdef",
			Database:        "app",
			TmpDir:          workTmp,
			LogFilePath:     logPath,
			DumpPath:        "-",
			Stdin:           strings.NewReader("SELECT 1;\n"),
			SanitizeOptions: SanitizeOptions{TargetDB: "app"},
		})
		if err != nil {
			t.Fatalf("noisy drain load failed: %v", err)
		}
		fi, err := os.Stat(logPath)
		if err != nil || fi.Size() < 64*1024 {
			t.Fatalf("expected >64KB drained into load.log, err=%v size=%d", err, fi.Size())
		}
		assertNoTempCNFLeft(t, workTmp)
	})
}

func TestExecuteClientLoad_TruncatedGzipAbortsClient(t *testing.T) {
	t.Setenv(helperEnvKey, "1")
	t.Setenv(helperModeKey, "slow-reader")

	tmp := t.TempDir()
	workTmp := filepath.Join(tmp, "tmp-trunc")
	logPath := filepath.Join(tmp, "logs", "trunc.log")
	gzPath := filepath.Join(tmp, "truncated.sql.gz")

	// Build a valid gzip payload > 256 KB then truncate mid-stream so gzip.Reader
	// returns io.ErrUnexpectedEOF after streaming initial blocks.
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	for i := 0; i < 4000; i++ {
		_, _ = gzw.Write([]byte(fmt.Sprintf("INSERT INTO t VALUES (%d, 'payload-row-%06d-data');\n", i, i)))
	}
	_ = gzw.Close()
	fullBytes := gzBuf.Bytes()
	if err := os.WriteFile(gzPath, fullBytes[:len(fullBytes)/2], 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := ExecuteClientLoad(context.Background(), ClientLoadRequest{
		ClientBinary:    mockBinaryPath(t),
		EngineFamily:    "mysql",
		Host:            "127.0.0.1",
		Port:            23109,
		User:            "dbbox_rw",
		Password:        "0123456789abcdef0123456789abcdef",
		Database:        "app",
		TmpDir:          workTmp,
		LogFilePath:     logPath,
		DumpPath:        gzPath,
		SanitizeOptions: SanitizeOptions{TargetDB: "app"},
	})
	if err == nil {
		t.Fatal("expected error for truncated .sql.gz dump, got nil")
	}
	if got := sandbox.ExitCode(err); got != sandbox.ExitRuntime {
		t.Fatalf("exit code = %d, want %d (err=%v)", got, sandbox.ExitRuntime, err)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "unexpected eof") && !strings.Contains(strings.ToLower(err.Error()), "reading sql dump") {
		t.Fatalf("expected dump read / unexpected EOF error, got: %v", err)
	}
	assertNoTempCNFLeft(t, workTmp)
}

func TestExecuteClientLoad_ValidationAndLogPathGuards(t *testing.T) {
	tmp := t.TempDir()
	dumpPath := filepath.Join(tmp, "ok.sql")
	if err := os.WriteFile(dumpPath, []byte("SELECT 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	baseReq := func() ClientLoadRequest {
		return ClientLoadRequest{
			ClientBinary: mockBinaryPath(t),
			EngineFamily: "mysql",
			Host:         "127.0.0.1",
			Port:         23102,
			User:         "dbbox_rw",
			Password:     "0123456789abcdef0123456789abcdef",
			Database:     "app",
			TmpDir:       filepath.Join(tmp, "work"),
			LogFilePath:  filepath.Join(tmp, "logs", "load.log"),
			DumpPath:     dumpPath,
		}
	}

	t.Run("leading_dash_database_rejected", func(t *testing.T) {
		req := baseReq()
		req.Database = "--execute=SELECT 1"
		_, err := ExecuteClientLoad(context.Background(), req)
		if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
			t.Fatalf("exit code = %d, want %d (err=%v)", got, sandbox.ExitUsage, err)
		}
	})

	t.Run("system_database_rejected", func(t *testing.T) {
		req := baseReq()
		req.Database = "mysql"
		_, err := ExecuteClientLoad(context.Background(), req)
		if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
			t.Fatalf("exit code = %d, want %d (err=%v)", got, sandbox.ExitUsage, err)
		}
	})

	t.Run("missing_tcp_port_rejected", func(t *testing.T) {
		req := baseReq()
		req.Port = 0
		_, err := ExecuteClientLoad(context.Background(), req)
		if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
			t.Fatalf("exit code = %d, want %d (err=%v)", got, sandbox.ExitUsage, err)
		}
	})

	t.Run("non_loopback_host_refused", func(t *testing.T) {
		req := baseReq()
		req.Host = "10.0.0.5"
		_, err := ExecuteClientLoad(context.Background(), req)
		if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
			t.Fatalf("exit code = %d, want %d (err=%v)", got, sandbox.ExitRefusal, err)
		}
	})

	t.Run("invalid_max_allowed_packet_rejected", func(t *testing.T) {
		req := baseReq()
		req.MaxAllowedPacket = "512M --evil"
		_, err := ExecuteClientLoad(context.Background(), req)
		if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
			t.Fatalf("exit code = %d, want %d (err=%v)", got, sandbox.ExitUsage, err)
		}
	})

	t.Run("directory_as_log_file_refused", func(t *testing.T) {
		req := baseReq()
		dirLog := filepath.Join(tmp, "logs-dir-as-file")
		if err := os.MkdirAll(dirLog, 0o700); err != nil {
			t.Fatal(err)
		}
		req.LogFilePath = dirLog
		_, err := ExecuteClientLoad(context.Background(), req)
		if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
			t.Fatalf("exit code = %d, want %d (err=%v)", got, sandbox.ExitRefusal, err)
		}
	})
}

func TestExecuteClientLoad_ErrorUnmaskingRedactsPIIAndCleansCNF(t *testing.T) {
	t.Setenv(helperEnvKey, "1")
	t.Setenv(helperModeKey, "early-sql-error")

	tmp := t.TempDir()
	workTmp := filepath.Join(tmp, "tmp-err")
	logPath := filepath.Join(tmp, "logs", "load.log")
	dumpPath := filepath.Join(tmp, "large.sql")

	var big bytes.Buffer
	line := "INSERT INTO users VALUES (1, 'placeholder@example.invalid');\n"
	for big.Len() < 2*1024*1024 {
		big.WriteString(line)
	}
	if err := os.WriteFile(dumpPath, big.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	l := New(nil)
	_, err := l.Load(context.Background(), ClientLoadRequest{
		ClientBinary:    mockBinaryPath(t),
		EngineFamily:    "mysql",
		Host:            "127.0.0.1",
		Port:            23102,
		User:            "dbbox_rw",
		Password:        "0123456789abcdef0123456789abcdef",
		Database:        "app",
		TmpDir:          workTmp,
		LogFilePath:     logPath,
		DumpPath:        dumpPath,
		SanitizeOptions: DefaultSanitizeOptions("app"),
	})
	if err == nil {
		t.Fatal("expected SQL error from mock client, got nil")
	}
	if got := sandbox.ExitCode(err); got != sandbox.ExitRuntime {
		t.Fatalf("exit code = %d, want %d (err=%v)", got, sandbox.ExitRuntime, err)
	}

	errMsg := err.Error()
	if !strings.Contains(errMsg, "ERROR 1062") || !strings.Contains(errMsg, "line 42") {
		t.Fatalf("expected unmasked SQL error in message, got: %q", errMsg)
	}
	lowerMsg := strings.ToLower(errMsg)
	if strings.Contains(lowerMsg, "broken pipe") || strings.Contains(lowerMsg, "pipe is being closed") {
		t.Fatalf("broken pipe error was not unmasked: %q", errMsg)
	}
	if strings.Contains(errMsg, "secret@real.com") {
		t.Fatalf("PII value leaked into returned error message: %q", errMsg)
	}

	logBody, rerr := os.ReadFile(logPath)
	if rerr != nil {
		t.Fatalf("failed to read load.log: %v", rerr)
	}
	if !strings.Contains(string(logBody), "secret@real.com") {
		t.Fatalf("expected full raw error in load.log, got: %q", string(logBody))
	}

	assertNoTempCNFLeft(t, workTmp)
}

func TestExecuteClientLoad_SanitizerBlockReturnsExitRefusal(t *testing.T) {
	t.Setenv(helperEnvKey, "1")
	t.Setenv(helperModeKey, "ok")

	tmp := t.TempDir()
	workTmp := filepath.Join(tmp, "tmp-refuse")
	logPath := filepath.Join(tmp, "logs", "refuse.log")
	dumpPath := filepath.Join(tmp, "malicious.sql")
	if err := os.WriteFile(dumpPath, []byte("SELECT 1;\n\\! id\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	l := New(nil)
	_, err := l.Load(context.Background(), ClientLoadRequest{
		ClientBinary:    mockBinaryPath(t),
		EngineFamily:    "mysql",
		Host:            "127.0.0.1",
		Port:            23102,
		User:            "dbbox_rw",
		Password:        "0123456789abcdef0123456789abcdef",
		Database:        "app",
		TmpDir:          workTmp,
		LogFilePath:     logPath,
		DumpPath:        dumpPath,
		SanitizeOptions: DefaultSanitizeOptions("app"),
	})
	if err == nil {
		t.Fatal("expected ExitRefusal for \\! id, got nil")
	}
	if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
		t.Fatalf("exit code = %d, want %d (err=%v)", got, sandbox.ExitRefusal, err)
	}
	assertNoTempCNFLeft(t, workTmp)

	_, err = l.Load(context.Background(), ClientLoadRequest{
		ClientBinary: mockBinaryPath(t),
		EngineFamily: "mysql",
		Host:         "127.0.0.1",
		Port:         23102,
		User:         "dbbox_admin",
		Password:     "0123456789abcdef0123456789abcdef",
		Database:     "app",
		TmpDir:       workTmp,
		LogFilePath:  logPath,
		DumpPath:     dumpPath,
	})
	if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
		t.Fatalf("non-dbbox_rw user exit code = %d, want %d (err=%v)", got, sandbox.ExitRefusal, err)
	}
}

func TestLoaderInspect(t *testing.T) {
	t.Run("a_gate_is_always_asked", func(t *testing.T) {
		refused := errors.New("refused")
		for _, path := range []string{"-", "dump.sql.gz"} {
			for _, want := range []sandbox.GateOptions{{}, {NoScan: true}, {AllowUnmasked: true}} {
				asked := false
				l := New(func(_ context.Context, dumpPath string, opts sandbox.GateOptions) (sandbox.GateResult, error) {
					asked = dumpPath == path && opts == want
					return sandbox.GateResult{}, refused
				})
				_, err := l.Inspect(context.Background(), path, want)
				if !asked || !errors.Is(err, refused) {
					t.Errorf("%s with %+v: asked=%t, %v", path, want, asked, err)
				}
				if sandbox.ExitCode(err) != sandbox.ExitRefusal || sandbox.ReasonOf(err) != sandbox.ReasonLoadFailed {
					t.Errorf("code %d, reason %q", sandbox.ExitCode(err), sandbox.ReasonOf(err))
				}
			}
		}
	})

	t.Run("stdin_without_a_gate", func(t *testing.T) {
		l := New(nil)
		res, err := l.Inspect(context.Background(), "-", sandbox.GateOptions{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Provenance != sandbox.ProvenanceUnverifiedLocal {
			t.Fatalf("Provenance = %q, want %q", res.Provenance, sandbox.ProvenanceUnverifiedLocal)
		}
	})

	t.Run("zst_rejected_with_exit_usage", func(t *testing.T) {
		l := New(nil)
		for _, p := range []string{"backup.sql.zst", "BACKUP.ZSTD"} {
			_, err := l.Inspect(context.Background(), p, sandbox.GateOptions{})
			if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
				t.Fatalf("path %q exit code = %d, want %d (err=%v)", p, got, sandbox.ExitUsage, err)
			}
		}
	})

	t.Run("nil_gate_returns_unverified_local", func(t *testing.T) {
		l := New(nil)
		res, err := l.Inspect(context.Background(), "dump.sql.gz", sandbox.GateOptions{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Provenance != sandbox.ProvenanceUnverifiedLocal {
			t.Fatalf("Provenance = %q, want %q", res.Provenance, sandbox.ProvenanceUnverifiedLocal)
		}
	})

	t.Run("custom_gate_delegation_evidence_with_noscan_and_refusal", func(t *testing.T) {
		gateCalls := 0
		l := New(func(ctx context.Context, dumpPath string, opts sandbox.GateOptions) (sandbox.GateResult, error) {
			gateCalls++
			if opts.EvidencePath != "" {
				return sandbox.GateResult{Provenance: "masked"}, nil
			}
			return sandbox.GateResult{}, sandbox.NewExitError(sandbox.ExitRefusal, "PII detected", errors.New("high severity"))
		})

		res, err := l.Inspect(context.Background(), "dump.sql.gz", sandbox.GateOptions{EvidencePath: "dump.evidence.json"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Provenance != "masked" {
			t.Fatalf("Provenance = %q, want %q", res.Provenance, "masked")
		}

		// Passing EvidencePath + NoScan must still invoke Gate instead of bypassing it.
		res, err = l.Inspect(context.Background(), "dump.sql.gz", sandbox.GateOptions{EvidencePath: "dump.evidence.json", NoScan: true})
		if err != nil {
			t.Fatalf("unexpected error with EvidencePath+NoScan: %v", err)
		}
		if res.Provenance != "masked" || gateCalls != 2 {
			t.Fatalf("expected Gate invoked for EvidencePath+NoScan, calls=%d prov=%q", gateCalls, res.Provenance)
		}

		_, err = l.Inspect(context.Background(), "dump.sql.gz", sandbox.GateOptions{})
		if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
			t.Fatalf("exit code = %d, want %d (err=%v)", got, sandbox.ExitRefusal, err)
		}
	})
}

func TestGateProvenanceText(t *testing.T) {
	for text, ok := range map[string]bool{
		"":                       true,
		"masked by acme 2.1 (ü)": true,
		strings.Repeat("x", sandbox.MaxProvenanceLen):   true,
		strings.Repeat("x", sandbox.MaxProvenanceLen+1): false,
		"two\nlines":  false,
		"\x1b[2Jgone": false,
		"\xff":        false,
	} {
		l := New(func(context.Context, string, sandbox.GateOptions) (sandbox.GateResult, error) {
			return sandbox.GateResult{Provenance: sandbox.Provenance(text)}, nil
		})
		res, err := l.Inspect(context.Background(), "dump.sql.gz", sandbox.GateOptions{})
		if (err == nil) != ok || (ok && string(res.Provenance) != text) {
			t.Errorf("%q: got %q, %v", text, res.Provenance, err)
		}
	}
}

func TestSanitizeErrorMessage(t *testing.T) {
	cases := []struct {
		name         string
		stderr       string
		mustContain  []string
		mustNotExist []string
	}{
		{
			name:         "duplicate_entry_redacts_pii",
			stderr:       "ERROR 1062 (23000) at line 42: Duplicate entry 'secret@real.com' for key 'users.email'\n",
			mustContain:  []string{"ERROR 1062", "line 42", "<redacted>", "users.email"},
			mustNotExist: []string{"secret@real.com"},
		},
		{
			name:         "syntax_error_near_with_nested_single_quotes",
			stderr:       "mysql: [Warning] Using a password on the command line.\nERROR 1064 (42000) at line 15: You have an error in your SQL syntax; check the manual near 'VALUES ('alice@corp.com', '555-0199')' at line 1\n",
			mustContain:  []string{"ERROR 1064", "line 15", "near '<redacted>' at line 1"},
			mustNotExist: []string{"alice@corp.com", "555-0199"},
		},
		{
			name:         "multiline_near_redacts_unquoted_numeric_pii_to_eol",
			stderr:       "ERROR 1064 (42000) at line 19: You have an error in your SQL syntax; check the manual near ''alice', 4111222233334444,\n'bob')' at line 1\n",
			mustContain:  []string{"ERROR 1064", "line 19", "near '<redacted>'"},
			mustNotExist: []string{"alice", "4111222233334444", "bob"},
		},
		{
			name:         "empty_stderr",
			stderr:       "   \n\t\n",
			mustContain:  []string{"database client exited with an error"},
			mustNotExist: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeErrorMessage(tc.stderr)
			for _, want := range tc.mustContain {
				if !strings.Contains(got, want) {
					t.Errorf("SanitizeErrorMessage() = %q, want substring %q", got, want)
				}
			}
			for _, forbid := range tc.mustNotExist {
				if strings.Contains(got, forbid) {
					t.Errorf("SanitizeErrorMessage() = %q, must NOT contain %q", got, forbid)
				}
			}
		})
	}
}

func TestBuildClientArgs_AlwaysSafeFlags(t *testing.T) {
	for _, req := range []ClientLoadRequest{
		{EngineFamily: "mysql", Port: 3306},
		{EngineFamily: "mysql", Socket: "/tmp/x.sock"},
		{EngineFamily: "mariadb", Port: 3306},
		{EngineFamily: "mariadb", Socket: "/tmp/x.sock", MariaDBSandboxFlag: true},
	} {
		args := buildClientArgs("x.cnf", req.EngineFamily, req)
		for _, want := range []string{"--binary-mode", "--local-infile=0"} {
			if !slices.Contains(args, want) {
				t.Errorf("%s port=%d socket=%q: %s is missing in %v", req.EngineFamily, req.Port, req.Socket, want, args)
			}
		}
	}
}
