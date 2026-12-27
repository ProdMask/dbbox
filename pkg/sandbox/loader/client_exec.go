package loader

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

const (
	defaultMaxAllowedPacket = "512M"
	maxCapturedStderrBytes  = 64 * 1024
)

var maxAllowedPacketPattern = regexp.MustCompile(`^[1-9][0-9]*[KMGkmg]?$`)

// ClientLoadRequest describes a hardened bundled-client dump import.
type ClientLoadRequest struct {
	ClientBinary       string
	EngineFamily       string // "mysql" | "mariadb"
	Host               string
	Port               int
	Socket             string
	User               string // MUST be "pm_rw"
	Password           string
	Database           string
	TmpDir             string
	LogFilePath        string
	DumpPath           string    // .sql, .sql.gz, or "-" (stdin when AllowStdin is true)
	Stdin              io.Reader // optional override for DumpPath == "-" (defaults to os.Stdin)
	AllowStdin         bool
	SanitizeOptions    SanitizeOptions
	MaxAllowedPacket   string // default "512M"
	MariaDBSandboxFlag bool   // passes "--sandbox" when EngineFamily == "mariadb"
}

// ClientLoadResult summarizes a completed dump load.
type ClientLoadResult struct {
	SanitizeStats SanitizeStats
	Duration      time.Duration
	LogFilePath   string
}

// ExecuteClientLoad streams a SQL dump through SanitizeStream into a hardened
// bundled mysql/mariadb client process running strictly as pm_rw.
func ExecuteClientLoad(ctx context.Context, req ClientLoadRequest) (ClientLoadResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()

	engineFamily, err := validateClientLoadRequest(&req)
	if err != nil {
		return ClientLoadResult{}, err
	}

	dumpReader, closeDump, err := openDumpReader(req)
	if err != nil {
		return ClientLoadResult{}, err
	}
	defer closeDump()

	// Write owner-only temporary --defaults-file (protected DACL/0600 enforced
	// BEFORE writing credentials) and guarantee retry-backed removal.
	cnfPath, err := writeTempDefaultsFile(req)
	if err != nil {
		return ClientLoadResult{}, err
	}
	defer func() { _ = sandbox.RemoveWithRetry(cnfPath) }()

	// Open owner-only log file (rejecting symlinks/junctions/dirs) to drain
	// stdout and stderr concurrently.
	logFile, err := openOwnerOnlyLogFile(req.LogFilePath)
	if err != nil {
		return ClientLoadResult{}, err
	}
	defer logFile.Close()

	args := buildClientArgs(cnfPath, engineFamily, req)

	cmdCtx, cancelCmd := context.WithCancel(ctx)
	defer cancelCmd()

	cmd := exec.CommandContext(cmdCtx, req.ClientBinary, args...)
	env := scrubClientEnv(os.Environ())
	// Point MySQL's login-path reader at a non-existent file inside TmpDir so
	// an ambient ~/.mylogin.cnf can never override credentials or host/port.
	env = append(env, "MYSQL_TEST_LOGIN_FILE="+filepath.Join(req.TmpDir, "no-login.cnf"))
	cmd.Env = env

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return ClientLoadResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "failed to create client stdin pipe", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinPipe.Close()
		return ClientLoadResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "failed to create client stdout pipe", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = stdoutPipe.Close()
		_ = stdinPipe.Close()
		return ClientLoadResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "failed to create client stderr pipe", err)
	}

	if err := cmd.Start(); err != nil {
		_ = stderrPipe.Close()
		_ = stdoutPipe.Close()
		_ = stdinPipe.Close()
		return ClientLoadResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "failed to start database client", err)
	}

	// Drain both stdout and stderr concurrently into logFile to prevent 4 KB
	// Windows pipe deadlocks while capturing a bounded tail copy of stderr.
	var (
		logMu     sync.Mutex
		stderrBuf boundedBuffer
		drainWG   sync.WaitGroup
	)
	stderrBuf.limit = maxCapturedStderrBytes

	drainWG.Add(2)
	go func() {
		defer drainWG.Done()
		drainToLog(stdoutPipe, logFile, &logMu, nil)
	}()
	go func() {
		defer drainWG.Done()
		drainToLog(stderrPipe, logFile, &logMu, &stderrBuf)
	}()

	sanOpts := req.SanitizeOptions
	if sanOpts.TargetDB == "" {
		sanOpts.TargetDB = req.Database
	}

	// Track dump/gzip read errors separately from stdin pipe write errors so a
	// truncated .sql.gz aborts the client while an early client SQL error does
	// NOT cancel the client before stderr is flushed.
	trackedReader := &errTrackingReader{r: dumpReader}
	stats, sanitizeErr := SanitizeStream(cmdCtx, trackedReader, stdinPipe, sanOpts)

	_ = stdinPipe.Close()
	readErr := trackedReader.Err()
	if sanitizeErr != nil {
		code := sandbox.ExitCode(sanitizeErr)
		if code == sandbox.ExitRefusal || code == sandbox.ExitUsage || readErr != nil {
			cancelCmd()
		}
	}

	// Complete all pipe reads BEFORE calling cmd.Wait() (required by os/exec),
	// and ALWAYS call cmd.Wait() BEFORE interpreting stdin write EPIPE errors.
	drainWG.Wait()
	waitErr := cmd.Wait()

	dumpCloseErr := closeDump()

	res := ClientLoadResult{
		SanitizeStats: stats,
		Duration:      time.Since(start),
		LogFilePath:   req.LogFilePath,
	}

	// Error unmasking precedence:
	// 1. Explicit sanitizer policy/usage refusals (ExitRefusal=3, ExitUsage=2).
	if sanitizeErr != nil {
		code := sandbox.ExitCode(sanitizeErr)
		if code == sandbox.ExitRefusal || code == sandbox.ExitUsage {
			return res, sanitizeErr
		}
	}

	// 2. Caller context cancellation / deadline takes priority over generic waitErr.
	if err := ctx.Err(); err != nil {
		return res, sandbox.NewExitError(sandbox.ExitRuntime, "SQL dump load canceled", err)
	}

	// 3. Dump read / gzip decompression error (which triggered cancelCmd).
	if readErr != nil {
		return res, sandbox.NewExitError(sandbox.ExitRuntime, "failed reading SQL dump stream", readErr)
	}

	// 4. Non-zero client exit wins over stdin write EPIPE / broken-pipe errors.
	if waitErr != nil {
		summary := SanitizeErrorMessage(stderrBuf.String())
		return res, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("SQL dump load failed: %s (full log: %s)", summary, req.LogFilePath),
			waitErr,
		)
	}

	// 5. Remaining stream errors.
	if sanitizeErr != nil {
		return res, sandbox.NewExitError(sandbox.ExitRuntime, "failed while streaming SQL dump", sanitizeErr)
	}

	// 6. Trailing gzip checksum / close errors.
	if dumpCloseErr != nil {
		return res, sandbox.NewExitError(sandbox.ExitRuntime, "failed to close SQL dump stream", dumpCloseErr)
	}

	return res, nil
}

func validateClientLoadRequest(req *ClientLoadRequest) (string, error) {
	if strings.TrimSpace(req.ClientBinary) == "" {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "database client binary path is required", nil)
	}
	if req.User != "pm_rw" {
		return "", sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump loader must connect strictly as pm_rw (refused user %q)", req.User),
			nil,
		)
	}
	if err := sandbox.ValidateDBName(req.Database); err != nil {
		return "", err
	}
	family := strings.ToLower(strings.TrimSpace(req.EngineFamily))
	if family != "mysql" && family != "mariadb" {
		return "", sandbox.NewExitError(
			sandbox.ExitUsage,
			fmt.Sprintf("unsupported engine family %q (expected mysql or mariadb)", req.EngineFamily),
			nil,
		)
	}
	if strings.TrimSpace(req.DumpPath) == "" {
		return "", sandbox.NewExitError(sandbox.ExitUsage, "dump path is required", nil)
	}
	if req.DumpPath == "-" && !req.AllowStdin {
		return "", sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"reading dump from stdin ('-') requires --no-scan",
			"pass --no-scan to allow streaming from stdin",
			nil,
		)
	}
	lowerDump := strings.ToLower(req.DumpPath)
	if strings.HasSuffix(lowerDump, ".zst") || strings.HasSuffix(lowerDump, ".zstd") {
		return "", sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"zstd (.zst) dumps are not supported in v0.1",
			"decompress the dump to .sql or .sql.gz before loading",
			nil,
		)
	}
	if req.Socket == "" {
		if req.Host == "" {
			req.Host = "127.0.0.1"
		} else if req.Host != "127.0.0.1" {
			return "", sandbox.NewExitError(
				sandbox.ExitRefusal,
				fmt.Sprintf("dump loader refuses non-loopback host %q (only 127.0.0.1 is allowed)", req.Host),
				nil,
			)
		}
		if req.Port < 1 || req.Port > 65535 {
			return "", sandbox.NewExitError(
				sandbox.ExitUsage,
				fmt.Sprintf("invalid TCP port %d for dump load (must be 1..65535)", req.Port),
				nil,
			)
		}
	}
	if strings.TrimSpace(req.TmpDir) == "" {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "temporary directory is required for dump loader", nil)
	}
	if strings.TrimSpace(req.LogFilePath) == "" {
		req.LogFilePath = filepath.Join(req.TmpDir, "load.log")
	}
	if strings.TrimSpace(req.MaxAllowedPacket) == "" {
		req.MaxAllowedPacket = defaultMaxAllowedPacket
	} else if !maxAllowedPacketPattern.MatchString(req.MaxAllowedPacket) {
		return "", sandbox.NewExitError(
			sandbox.ExitUsage,
			fmt.Sprintf("invalid max-allowed-packet value %q", req.MaxAllowedPacket),
			nil,
		)
	}
	if containsControlOrNewline(req.User) || containsControlOrNewline(req.Password) ||
		containsControlOrNewline(req.Host) || containsControlOrNewline(req.Socket) {
		return "", sandbox.NewExitError(sandbox.ExitRefusal, "invalid control character in database client connection parameter", nil)
	}
	return family, nil
}

func containsControlOrNewline(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7F {
			return true
		}
	}
	return false
}

func openDumpReader(req ClientLoadRequest) (io.Reader, func() error, error) {
	if req.DumpPath == "-" {
		r := req.Stdin
		if r == nil {
			r = os.Stdin
		}
		return r, func() error { return nil }, nil
	}

	f, err := os.Open(req.DumpPath)
	if err != nil {
		return nil, nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("failed to open dump %q", req.DumpPath), err)
	}

	if strings.HasSuffix(strings.ToLower(req.DumpPath), ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			_ = f.Close()
			return nil, nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("failed to decompress gzip dump %q", req.DumpPath), err)
		}
		var once sync.Once
		var closeErr error
		closeFn := func() error {
			once.Do(func() {
				gerr := gz.Close()
				ferr := f.Close()
				if gerr != nil {
					closeErr = gerr
				} else {
					closeErr = ferr
				}
			})
			return closeErr
		}
		return gz, closeFn, nil
	}

	var once sync.Once
	var closeErr error
	closeFn := func() error {
		once.Do(func() {
			closeErr = f.Close()
		})
		return closeErr
	}
	return f, closeFn, nil
}

func openOwnerOnlyLogFile(logPath string) (*os.File, error) {
	if err := sandbox.EnsureOwnerOnlyDir(filepath.Dir(logPath)); err != nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "failed to prepare owner-only load log directory", err)
	}

	// Refuse existing symlinks, junctions, directories, or non-regular files.
	if fi, err := os.Lstat(logPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, sandbox.NewExitError(
				sandbox.ExitRefusal,
				fmt.Sprintf("refusing non-regular or symlink load log path %q", logPath),
				nil,
			)
		}
	} else if !os.IsNotExist(err) {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "failed to inspect load log path", err)
	}

	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "failed to open load log file", err)
	}

	if err := sandbox.EnforceOwnerOnlyFile(logPath); err != nil {
		_ = logFile.Close()
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "failed to enforce owner-only permissions on load log file", err)
	}
	return logFile, nil
}

func writeTempDefaultsFile(req ClientLoadRequest) (string, error) {
	if err := sandbox.EnsureOwnerOnlyDir(req.TmpDir); err != nil {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "failed to prepare owner-only loader tmp dir", err)
	}
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "failed to generate random defaults-file suffix", err)
	}
	cnfPath := filepath.Join(req.TmpDir, "load-"+hex.EncodeToString(rnd[:])+".cnf")

	// Create empty file first and enforce owner-only permissions/DACL BEFORE
	// writing plaintext credentials so there is zero exposure window.
	f, err := os.OpenFile(cnfPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "failed to create temporary client defaults file", err)
	}
	if err := sandbox.EnforceOwnerOnlyFile(cnfPath); err != nil {
		_ = f.Close()
		_ = sandbox.RemoveWithRetry(cnfPath)
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "failed to enforce owner-only permissions on temporary client defaults file", err)
	}

	var b strings.Builder
	b.WriteString("[client]\n")
	b.WriteString("user=")
	b.WriteString(escapeCNFValue(req.User))
	b.WriteByte('\n')
	b.WriteString("password=")
	b.WriteString(escapeCNFValue(req.Password))
	b.WriteByte('\n')
	if req.Socket != "" {
		b.WriteString("socket=")
		b.WriteString(escapeCNFValue(req.Socket))
		b.WriteByte('\n')
	} else {
		host := req.Host
		if host == "" {
			host = "127.0.0.1"
		}
		b.WriteString("host=")
		b.WriteString(escapeCNFValue(host))
		b.WriteByte('\n')
		if req.Port > 0 {
			b.WriteString("port=")
			b.WriteString(strconv.Itoa(req.Port))
			b.WriteByte('\n')
		}
	}

	if _, err := io.WriteString(f, b.String()); err != nil {
		_ = f.Close()
		_ = sandbox.RemoveWithRetry(cnfPath)
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "failed to write temporary client defaults file", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = sandbox.RemoveWithRetry(cnfPath)
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "failed to sync temporary client defaults file", err)
	}
	if err := f.Close(); err != nil {
		_ = sandbox.RemoveWithRetry(cnfPath)
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "failed to close temporary client defaults file", err)
	}
	return cnfPath, nil
}

func escapeCNFValue(v string) string {
	escaped := strings.ReplaceAll(v, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

// buildClientArgs constructs the hardened mysql/mariadb client argv with
// --defaults-file strictly at index 0 (argv[1] of the child process).
func buildClientArgs(cnfPath, engineFamily string, req ClientLoadRequest) []string {
	args := []string{
		"--defaults-file=" + cnfPath, // STRICTLY argv[1] (never --defaults-extra-file)
		"--binary-mode",              // Bare flag (MariaDB rejects --binary-mode=1)
		"--local-infile=0",
		"--batch",
		"--raw",
		"--max-allowed-packet=" + req.MaxAllowedPacket,
		"--default-character-set=utf8mb4",
		"--user=" + req.User, // Explicit user prevents login-path override; password stays in --defaults-file.
	}

	if req.Socket != "" {
		// Unix socket transport: omit --protocol=TCP and --ssl-mode=REQUIRED.
		args = append(args, "--socket="+req.Socket)
	} else {
		host := req.Host
		if host == "" {
			host = "127.0.0.1"
		}
		args = append(args,
			"--protocol=TCP",
			"--host="+host,
			"--port="+strconv.Itoa(req.Port),
		)
		if engineFamily == "mysql" {
			args = append(args, "--ssl-mode=REQUIRED")
		}
	}

	if engineFamily == "mariadb" && req.MariaDBSandboxFlag {
		args = append(args, "--sandbox")
	}

	args = append(args, req.Database)
	return args
}

// scrubClientEnv removes all MYSQL_*, MARIADB_*, and LIBMYSQL_* environment
// variables (case-insensitive) so ambient settings cannot hijack the bundled client.
func scrubClientEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, entry := range environ {
		key := entry
		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			key = entry[:idx]
		}
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "MYSQL_") ||
			strings.HasPrefix(upper, "MARIADB_") ||
			strings.HasPrefix(upper, "LIBMYSQL_") {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func drainToLog(r io.Reader, logFile *os.File, mu *sync.Mutex, capBuf *boundedBuffer) {
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			mu.Lock()
			_, _ = logFile.Write(chunk)
			mu.Unlock()
			if capBuf != nil {
				capBuf.Write(chunk)
			}
		}
		if err != nil {
			return
		}
	}
}

type errTrackingReader struct {
	r   io.Reader
	mu  sync.Mutex
	err error
}

func (e *errTrackingReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		e.mu.Lock()
		if e.err == nil {
			e.err = err
		}
		e.mu.Unlock()
	}
	return n, err
}

func (e *errTrackingReader) Err() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.err
}

type boundedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit <= 0 || len(p) == 0 {
		return
	}
	if len(p) >= b.limit {
		b.buf.Reset()
		b.buf.Write(p[len(p)-b.limit:])
		return
	}
	if b.buf.Len()+len(p) > b.limit {
		excess := b.buf.Len() + len(p) - b.limit
		b.buf.Next(excess)
	}
	b.buf.Write(p)
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
