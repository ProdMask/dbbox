// Package engine implements database engine drivers (MySQL 8.0/8.4 and MariaDB
// 10.11/11.8), verified binary resolution and pure-Go archive extraction,
// OS-specific preflight diagnostics, and golden datadir template caching.
package engine

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/port"
)

const (
	defaultRAMSize          = "64M"
	defaultTimezone         = "+00:00"
	defaultMaxAllowedPacket = "512M"
	defaultMaxConnections   = "60"
	maxProbeOutputBytes     = 256 * 1024
)

var (
	versionRegex      = regexp.MustCompile(`(?i)\bVer\s+([0-9]+\.[0-9]+\.[0-9]+)`)
	safeHostnameRegex = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	safeOSUserRegex   = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,32}$`)

	// The first start of a fresh program can take long while a virus scanner
	// or Gatekeeper reads it.
	versionProbeTimeout = 60 * time.Second

	// Injectable host identity lookups for deterministic bootstrap SQL tests.
	currentHostnameFn   = os.Hostname
	currentOSUsernameFn = detectCurrentOSUsername
)

// Windows Winsock disconnect error numbers checked alongside syscall errnos.
const (
	winErrConnAborted syscall.Errno = 10053
	winErrConnReset   syscall.Errno = 10054
)

// TemplateConfig configures golden datadir template initialization.
type TemplateConfig struct {
	LCTN     int
	Version  string
	EmptyDir string
	// BadMadeAt is the creation time (TemplateMadeAt) of a template that turned
	// out not to work. That one is replaced, a newer one is used.
	BadMadeAt time.Time
}

// StartConfig provides all runtime paths, network coordinates, and process
// metadata needed to build engine server startup arguments.
type StartConfig struct {
	BaseDir      string
	Inst         sandbox.Instance
	DataDir      string
	TmpDir       string
	EmptyDir     string
	ErrorLogPath string
	Port         int
	SocketPath   string
	InitSQLPath  string
	// UID optionally overrides the effective Unix user ID (defaults to
	// os.Geteuid() when nil). On Unix platforms, an effective UID of 0 adds
	// --user=root so credential dropping never clears Pdeathsig. Ignored on
	// Windows.
	UID *int
}

// Driver abstracts engine-specific server initialization, startup flags,
// bootstrap/per-boot SQL generation, DSN formatting, ownership verification,
// graceful shutdown, and startup error classification.
type Driver interface {
	Family() string
	ExpectedExeNames() []string
	DetectSystemInstall(spec sandbox.EngineSpec) (string, bool)
	ValidateHostCompat(inst sandbox.Instance, fsCaseSensitive bool) error
	InitGoldenTemplate(ctx context.Context, basedir, tplDataDir string, cfg TemplateConfig) error
	// ibdata1 must stay in cfg.DataDir: its lock is what tells whether a server
	// uses the folder. Options that users can add must never include
	// innodb_data_home_dir or innodb_data_file_path.
	BuildStartArgs(cfg StartConfig) (bin string, args []string, err error)
	GenerateBootstrapSQL(inst sandbox.Instance, creds sandbox.Credentials) (string, error)
	GeneratePerBootInitSQL(inst sandbox.Instance, creds sandbox.Credentials) (string, error)
	AdminDSN(host string, port int, socket string, creds sandbox.Credentials) string
	FormatDSN(inst sandbox.Instance, host string, port int, creds sandbox.Credentials, role sandbox.Role, format string, withPassword bool) (string, error)
	VerifyOwnership(ctx context.Context, db *sql.DB, expectedDataDir, expectedOwnerID string) error
	QuiesceAndShutdown(ctx context.Context, db *sql.DB, fast bool) error
	ClassifyStartupError(exitCode int, errorLogTail string) *sandbox.DiagnosedError
	ClientBinary(basedir string) (string, bool)
}

// SearchInstalled is false in tests, so that a server that is installed on the computer
// doesn't change what they see.
var SearchInstalled = true

// DriverFor returns the Driver implementation for the requested engine family
// ("mysql" or "mariadb"), or ExitUsage (2) for unsupported families.
func DriverFor(family string) (Driver, error) {
	switch strings.ToLower(strings.TrimSpace(family)) {
	case "mysql":
		return &mysqlDriver{}, nil
	case "mariadb":
		return &mariadbDriver{}, nil
	default:
		return nil, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("unsupported engine family %q", family),
			"supported engine families are 'mysql' (8.0, 8.4) and 'mariadb' (10.11, 11.8)",
			nil,
		)
	}
}

func validateHostCompatForOS(inst sandbox.Instance, fsCaseSensitive bool, goos string) error {
	if inst.Database != "" {
		if err := sandbox.ValidateDBName(inst.Database); err != nil {
			return err
		}
	}
	if inst.Timezone != "" {
		if err := sandbox.ValidateTimezone(inst.Timezone); err != nil {
			return err
		}
	}
	if inst.RAM != "" {
		if _, err := sandbox.ValidateRAMSize(inst.RAM); err != nil {
			return err
		}
	}
	if goos == runtime.GOOS {
		lctn := inst.LCTN
		_, err := sandbox.DefaultAndValidateLCTN(&lctn, fsCaseSensitive)
		return err
	}
	return validateLCTNForOS(inst.LCTN, fsCaseSensitive, goos)
}

func validateLCTNForOS(lctn int, fsCaseSensitive bool, goos string) error {
	if lctn < 0 || lctn > 2 {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("invalid lower_case_table_names=%d: must be 0, 1, or 2", lctn),
			"omit --lower-case-table-names to use the host filesystem default, or pass 0, 1, or 2",
			nil,
		)
	}
	if goos == "windows" {
		if lctn == 0 {
			return sandbox.NewExitErrorWithHint(
				sandbox.ExitRefusal,
				"lower_case_table_names=0 is forbidden on Windows",
				"use lower_case_table_names=1 (default) or 2",
				nil,
			)
		}
		return nil
	}
	if fsCaseSensitive {
		if lctn == 2 {
			return sandbox.NewExitErrorWithHint(
				sandbox.ExitRefusal,
				"lower_case_table_names=2 is incompatible with a case-sensitive filesystem",
				"use lower_case_table_names=0 (default) or 1",
				nil,
			)
		}
		return nil
	}
	if lctn == 0 {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitRefusal,
			fmt.Sprintf("lower_case_table_names=0 is forbidden on a case-insensitive %s filesystem", goos),
			"use lower_case_table_names=1 or 2",
			nil,
		)
	}
	return nil
}

// verifyOwnershipCommon executes Factor 4 of Tier-1 ownership verification:
// confirms @@datadir resolves to expectedDataDir and _dbbox.meta
// row id=1 matches expectedOwnerID. Always fails closed with ExitRefusal (3).
func verifyOwnershipCommon(ctx context.Context, db *sql.DB, expectedDataDir, expectedOwnerID string) error {
	if db == nil {
		return sandbox.NewExitError(sandbox.ExitRefusal, "refusing ownership check: database handle is nil", nil)
	}
	if strings.TrimSpace(expectedDataDir) == "" {
		return sandbox.NewExitError(sandbox.ExitRefusal, "refusing ownership check: expected datadir is empty", nil)
	}
	wantOwner := strings.TrimSpace(expectedOwnerID)
	if wantOwner == "" {
		return sandbox.NewExitError(sandbox.ExitRefusal, "refusing ownership check: expected owner_id is empty", nil)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var actualDataDir string
	if err := db.QueryRowContext(ctx, "SELECT @@datadir").Scan(&actualDataDir); err != nil {
		return sandbox.NewExitError(sandbox.ExitRefusal, "refusing ownership check: failed to query @@datadir", err)
	}
	actualDataDir = strings.TrimSpace(actualDataDir)
	if actualDataDir == "" {
		return sandbox.NewExitError(sandbox.ExitRefusal, "refusing ownership check: server returned empty @@datadir", nil)
	}
	if !isSameFolder(actualDataDir, expectedDataDir) {
		return sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("refusing ownership check: server @@datadir %q does not match expected %q", actualDataDir, expectedDataDir),
			nil,
		)
	}

	var actualOwner string
	if err := db.QueryRowContext(ctx, "SELECT owner_id FROM _dbbox.meta WHERE id = 1").Scan(&actualOwner); err != nil {
		return sandbox.NewExitError(sandbox.ExitRefusal, "refusing ownership check: failed to query _dbbox.meta owner_id", err)
	}
	actualOwner = strings.TrimSpace(actualOwner)
	if len(actualOwner) != len(wantOwner) || subtle.ConstantTimeCompare([]byte(actualOwner), []byte(wantOwner)) != 1 {
		return sandbox.NewExitError(sandbox.ExitRefusal, "refusing ownership check: _dbbox.meta owner_id mismatch", nil)
	}

	return nil
}

// quiesceAndShutdownCommon optionally forces a full InnoDB slow shutdown
// (innodb_fast_shutdown = 0) and then executes SQL SHUTDOWN. Connection-close
// and reset errors returned on SHUTDOWN itself (when the server closes sockets
// mid-shutdown) are treated as success, while server-side SQL errors (such as
// Access Denied) fail closed, and so do context errors before SHUTDOWN is sent.
// After that the server shuts down, however late its answer is.
func quiesceAndShutdownCommon(ctx context.Context, db *sql.DB, fast bool) error {
	if db == nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "cannot shut down database: handle is nil", nil)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// With a connection in hand an error of SHUTDOWN is not one of the login.
	conn, err := db.Conn(ctx)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "failed to connect for SQL SHUTDOWN", err)
	}
	defer func() { _ = conn.Close() }()
	if !fast {
		if _, err := conn.ExecContext(ctx, "SET GLOBAL innodb_fast_shutdown = 0"); err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, "failed to set innodb_fast_shutdown = 0 before shutdown", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "no time left for SQL SHUTDOWN", err)
	}
	if _, err := conn.ExecContext(ctx, "SHUTDOWN"); err != nil {
		if isExpectedShutdownDisconnect(err) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return nil
		}
		return sandbox.NewExitError(sandbox.ExitRuntime, "failed to execute SQL SHUTDOWN", err)
	}
	return nil
}

func isExpectedShutdownDisconnect(err error) bool {
	if err == nil {
		return false
	}
	// Never mask server-side SQL errors (e.g., missing SHUTDOWN privilege).
	var mysqlErr *mysql.MySQLError
	if errors.As(err, &mysqlErr) {
		return false
	}
	// Never mask caller cancellation or deadline expiry.
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, driver.ErrBadConn) ||
		errors.Is(err, mysql.ErrInvalidConn) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if errno == winErrConnReset || errno == winErrConnAborted {
			return true
		}
	}
	return false
}

func classifyStartupErrorCommon(exitCode int, errorLogTail string) *sandbox.DiagnosedError {
	if port.IsBindConflictError(errorLogTail) {
		return &sandbox.DiagnosedError{
			Reason:      sandbox.ReasonPortInUse,
			Retryable:   true,
			Summary:     "database server failed to bind TCP port (address already in use)",
			Remediation: "retrying with a fresh candidate port or pass a free port via --port",
		}
	}

	if diag := diagnosePlatformStartup(exitCode, errorLogTail, ""); diag != nil {
		return diag
	}

	lower := strings.ToLower(errorLogTail)
	switch {
	case strings.Contains(lower, "different lower_case_table_names settings"):
		return &sandbox.DiagnosedError{
			Retryable:   false,
			Summary:     "lower_case_table_names setting does not match initialized datadir",
			Remediation: "recreate the sandbox with --recreate or match the template's lower_case_table_names value",
		}
	case strings.Contains(lower, "illegal or unknown default time zone") || strings.Contains(lower, "unknown or incorrect time zone"):
		return &sandbox.DiagnosedError{
			Retryable:   false,
			Summary:     "server rejected default-time-zone setting",
			Remediation: "use SYSTEM or a numeric UTC offset between -13:59 and +14:00 (e.g., +00:00)",
		}
	case strings.Contains(lower, "can't create/write to file") || strings.Contains(lower, "permission denied"):
		return &sandbox.DiagnosedError{
			Retryable:   false,
			Summary:     "database server could not read or write datadir/tmpdir files",
			Remediation: "check ownership and permissions of the sandbox state directory",
		}
	}

	summary := fmt.Sprintf("database server exited with status %d", exitCode)
	if tail := lastNonEmptyLine(errorLogTail); tail != "" {
		summary = fmt.Sprintf("%s: %s", summary, tail)
	}
	return &sandbox.DiagnosedError{
		Retryable:   false,
		Summary:     summary,
		Remediation: "inspect the server error log for full startup diagnostics",
	}
}

func formatDSNCommon(
	family string,
	inst sandbox.Instance,
	host string,
	portNum int,
	creds sandbox.Credentials,
	role sandbox.Role,
	format string,
	withPassword bool,
) (string, error) {
	if strings.TrimSpace(host) == "" {
		host = "127.0.0.1"
	}
	if portNum < 1 || portNum > 65535 {
		return "", sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid port %d for DSN formatting", portNum), nil)
	}

	var user, pass, dbName string
	switch role {
	case sandbox.RoleRW:
		user = firstNonEmpty(creds.RWUser, "dbbox_rw")
		pass = creds.RWPassword
		dbName = inst.Database
	case sandbox.RoleRO:
		user = firstNonEmpty(creds.ROUser, "dbbox_ro")
		pass = creds.ROPassword
		dbName = inst.Database
	case sandbox.RoleAdmin:
		user = firstNonEmpty(creds.AdminUser, "dbbox_admin")
		pass = creds.AdminPassword
		dbName = ""
	default:
		return "", sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("unsupported role %q", role),
			"use one of: rw, ro, admin",
			nil,
		)
	}

	uriDSN := buildURIDSN(host, portNum, user, pass, dbName, withPassword)
	goDSN := buildGoDSN(family, host, portNum, user, pass, dbName, withPassword)
	jdbcDSN := buildJDBCDSN(family, host, portNum, user, pass, dbName, withPassword)

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "uri":
		return uriDSN, nil
	case "go":
		return goDSN, nil
	case "jdbc":
		return jdbcDSN, nil
	case "env":
		var b strings.Builder
		b.WriteString("MYSQL_HOST=" + host + "\n")
		b.WriteString("MYSQL_TCP_PORT=" + strconv.Itoa(portNum) + "\n")
		b.WriteString("MYSQL_USER=" + user + "\n")
		if dbName != "" {
			b.WriteString("MYSQL_DB=" + dbName + "\n")
		}
		b.WriteString("DBBOX_DSN=" + uriDSN + "\n")
		if withPassword {
			b.WriteString("DATABASE_URL=" + uriDSN + "\n")
			b.WriteString("MYSQL_PWD=" + pass + "\n")
			b.WriteString("DBBOX_PASSWORD=" + pass + "\n")
		}
		return strings.TrimRight(b.String(), "\n"), nil
	case "shell":
		var b strings.Builder
		b.WriteString("export MYSQL_HOST=" + shellSingleQuote(host) + "\n")
		b.WriteString("export MYSQL_TCP_PORT=" + shellSingleQuote(strconv.Itoa(portNum)) + "\n")
		b.WriteString("export MYSQL_USER=" + shellSingleQuote(user) + "\n")
		if dbName != "" {
			b.WriteString("export MYSQL_DB=" + shellSingleQuote(dbName) + "\n")
		}
		b.WriteString("export DBBOX_DSN=" + shellSingleQuote(uriDSN) + "\n")
		if withPassword {
			b.WriteString("export DATABASE_URL=" + shellSingleQuote(uriDSN) + "\n")
			b.WriteString("export MYSQL_PWD=" + shellSingleQuote(pass) + "\n")
			b.WriteString("export DBBOX_PASSWORD=" + shellSingleQuote(pass) + "\n")
		}
		return strings.TrimRight(b.String(), "\n"), nil
	case "json":
		payload := struct {
			SchemaVersion    int    `json:"schema_version"`
			Engine           string `json:"engine"`
			Role             string `json:"role"`
			Host             string `json:"host"`
			Port             int    `json:"port"`
			User             string `json:"user"`
			PasswordIncluded bool   `json:"password_included"`
			Password         string `json:"password,omitempty"`
			Database         string `json:"database,omitempty"`
			DSN              string `json:"dsn"`
			GoDSN            string `json:"go_dsn"`
			JDBCDSN          string `json:"jdbc_dsn"`
		}{
			SchemaVersion:    sandbox.OutputVersion,
			Engine:           family,
			Role:             string(role),
			Host:             host,
			Port:             portNum,
			User:             user,
			PasswordIncluded: withPassword,
			Database:         dbName,
			DSN:              uriDSN,
			GoDSN:            goDSN,
			JDBCDSN:          jdbcDSN,
		}
		if withPassword {
			payload.Password = pass
		}
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			return "", sandbox.NewExitError(sandbox.ExitRuntime, "encode DSN JSON", err)
		}
		return strings.TrimRight(b.String(), "\n"), nil
	default:
		return "", sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("unsupported DSN format %q", format),
			"use one of: uri, go, jdbc, env, shell, json",
			nil,
		)
	}
}

func buildURIDSN(host string, portNum int, user, pass, dbName string, withPassword bool) string {
	var auth string
	if withPassword {
		auth = url.UserPassword(user, pass).String()
	} else {
		auth = url.User(user).String()
	}
	pathPart := "/"
	if dbName != "" {
		pathPart = "/" + url.PathEscape(dbName)
	}
	// No parameters: drivers take different ones and refuse those they don't know.
	return fmt.Sprintf("mysql://%s@%s:%d%s", auth, host, portNum, pathPart)
}

func buildGoDSN(family, host string, portNum int, user, pass, dbName string, withPassword bool) string {
	auth := user
	if withPassword {
		auth = user + ":" + pass
	}
	params := "parseTime=true"
	if family == "mysql" {
		params = "tls=skip-verify&parseTime=true"
	}
	return fmt.Sprintf("%s@tcp(%s:%d)/%s?%s", auth, host, portNum, dbName, params)
}

func buildJDBCDSN(family, host string, portNum int, user, pass, dbName string, withPassword bool) string {
	scheme := "jdbc:mysql"
	if family == "mariadb" {
		scheme = "jdbc:mariadb"
	}
	pathPart := "/"
	if dbName != "" {
		pathPart = "/" + url.PathEscape(dbName)
	}
	params := []string{"user=" + url.QueryEscape(user)}
	if withPassword {
		params = append(params, "password="+url.QueryEscape(pass))
	}
	if family == "mysql" {
		params = append(params, "useSSL=true", "allowPublicKeyRetrieval=true")
	}
	return fmt.Sprintf("%s://%s:%d%s?%s", scheme, host, portNum, pathPart, strings.Join(params, "&"))
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// isSameFolder compares the folders and not their names: the server may know its
// folder by a short name, through a link or in other letters.
func isSameFolder(a, b string) bool {
	fa, errA := os.Stat(a)
	fb, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(fa, fb)
}

// validateBootstrapInputs validates inst and creds before emitting SQL.
func validateBootstrapInputs(inst sandbox.Instance, creds sandbox.Credentials) (adminUser, rwUser, roUser string, err error) {
	if err := sandbox.ValidateDBName(inst.Database); err != nil {
		return "", "", "", err
	}
	if err := validateSQLSafeValue("owner_id", inst.OwnerID); err != nil {
		return "", "", "", err
	}
	adminUser = firstNonEmpty(creds.AdminUser, "dbbox_admin")
	rwUser = firstNonEmpty(creds.RWUser, "dbbox_rw")
	roUser = firstNonEmpty(creds.ROUser, "dbbox_ro")

	for _, pair := range []struct {
		label string
		val   string
	}{
		{"admin user", adminUser},
		{"admin password", creds.AdminPassword},
		{"rw user", rwUser},
		{"rw password", creds.RWPassword},
		{"ro user", roUser},
		{"ro password", creds.ROPassword},
	} {
		if err := validateSQLSafeValue(pair.label, pair.val); err != nil {
			return "", "", "", err
		}
	}
	return adminUser, rwUser, roUser, nil
}

func validateSQLSafeValue(label, v string) error {
	if strings.TrimSpace(v) == "" {
		return sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("missing %s for SQL generation", label), nil)
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < 0x20 || c == 0x7F || c == '\'' || c == '\\' || c == '`' || c == '"' || c == ';' {
			return sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid character in %s", label), nil)
		}
	}
	return nil
}

func writeRoleSetupSQL(
	b *strings.Builder,
	inst sandbox.Instance,
	creds sandbox.Credentials,
	adminUser, rwUser, roUser string,
	rwGlobalPrivs string,
) {
	escapedDB := sandbox.EscapeGrantIdentifier(inst.Database)
	escapedMetaDB := sandbox.EscapeGrantIdentifier("_dbbox")
	// Databases that test suites and tools create next to the application's own.
	rwPatterns := []string{escapedDB, `test\_%`, `prisma\_migrate\_shadow\_db\_%`}
	if !coversSystemDB(inst.Database) {
		rwPatterns = append(rwPatterns, escapedDB+`\_%`)
	}
	hosts := []string{"127.0.0.1", "localhost"}

	for _, host := range hosts {
		fmt.Fprintf(b, "CREATE USER IF NOT EXISTS '%s'@'%s' IDENTIFIED BY '%s';\n", adminUser, host, creds.AdminPassword)
		fmt.Fprintf(b, "ALTER USER '%s'@'%s' IDENTIFIED BY '%s' ACCOUNT UNLOCK;\n", adminUser, host, creds.AdminPassword)
		fmt.Fprintf(b, "GRANT ALL PRIVILEGES ON *.* TO '%s'@'%s' WITH GRANT OPTION;\n", adminUser, host)
		fmt.Fprintf(b, "GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%s';\n", escapedMetaDB, adminUser, host)

		fmt.Fprintf(b, "CREATE USER IF NOT EXISTS '%s'@'%s' IDENTIFIED BY '%s';\n", rwUser, host, creds.RWPassword)
		fmt.Fprintf(b, "ALTER USER '%s'@'%s' IDENTIFIED BY '%s' ACCOUNT UNLOCK;\n", rwUser, host, creds.RWPassword)
		for _, pattern := range rwPatterns {
			fmt.Fprintf(b, "GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%s';\n", pattern, rwUser, host)
		}
		fmt.Fprintf(b, "GRANT %s ON *.* TO '%s'@'%s';\n", rwGlobalPrivs, rwUser, host)

		fmt.Fprintf(b, "CREATE USER IF NOT EXISTS '%s'@'%s' IDENTIFIED BY '%s';\n", roUser, host, creds.ROPassword)
		fmt.Fprintf(b, "ALTER USER '%s'@'%s' IDENTIFIED BY '%s' ACCOUNT UNLOCK;\n", roUser, host, creds.ROPassword)
		fmt.Fprintf(b, "GRANT SELECT, SHOW VIEW ON `%s`.* TO '%s'@'%s';\n", escapedDB, roUser, host)
	}
}

// coversSystemDB reports whether the names that start with db and an underscore
// include a system database.
func coversSystemDB(db string) bool {
	for _, system := range []string{"information_schema", "performance_schema"} {
		if strings.HasPrefix(system, strings.ToLower(db)+"_") {
			return true
		}
	}
	return false
}

func generateBootstrapSQLCommon(
	inst sandbox.Instance,
	creds sandbox.Credentials,
	rwGlobalPrivs string,
) (string, error) {
	adminUser, rwUser, roUser, err := validateBootstrapInputs(inst, creds)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	// Drop the vendor sample database first: the application database may have
	// the same name.
	b.WriteString("DROP DATABASE IF EXISTS `test`;\n")
	// No COLLATE: with the default of the server, text in routines and new tables
	// compares with the tables of a dump from the same server version.
	fmt.Fprintf(&b, "CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4;\n", inst.Database)
	b.WriteString("CREATE DATABASE IF NOT EXISTS `_dbbox` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n")
	b.WriteString("CREATE TABLE IF NOT EXISTS `_dbbox`.`meta` (`id` TINYINT UNSIGNED NOT NULL PRIMARY KEY, `owner_id` VARCHAR(64) NOT NULL, `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP) ENGINE=InnoDB;\n")
	fmt.Fprintf(&b, "INSERT INTO `_dbbox`.`meta` (`id`, `owner_id`) VALUES (1, '%s') ON DUPLICATE KEY UPDATE `owner_id` = '%s';\n", inst.OwnerID, inst.OwnerID)

	writeRoleSetupSQL(&b, inst, creds, adminUser, rwUser, roUser, rwGlobalPrivs)

	b.WriteString("DROP USER IF EXISTS ''@'localhost';\n")
	b.WriteString("DROP USER IF EXISTS 'root'@'127.0.0.1';\n")
	b.WriteString("DROP USER IF EXISTS 'root'@'::1';\n")
	if hostName, err := currentHostnameFn(); err == nil {
		hostName = strings.TrimSpace(hostName)
		lowerHost := strings.ToLower(hostName)
		if hostName != "" && lowerHost != "localhost" && lowerHost != "127.0.0.1" && lowerHost != "::1" && safeHostnameRegex.MatchString(hostName) {
			fmt.Fprintf(&b, "DROP USER IF EXISTS 'root'@'%s';\n", hostName)
			fmt.Fprintf(&b, "DROP USER IF EXISTS ''@'%s';\n", hostName)
		}
	}
	if osUser := strings.TrimSpace(currentOSUsernameFn()); shouldDropOSBootstrapUser(osUser, adminUser, rwUser, roUser) {
		fmt.Fprintf(&b, "DROP USER IF EXISTS '%s'@'localhost';\n", osUser)
	}
	b.WriteString("ALTER USER IF EXISTS 'root'@'localhost' ACCOUNT LOCK;\n")
	b.WriteString("FLUSH PRIVILEGES;\n")

	return b.String(), nil
}

func detectCurrentOSUsername() string {
	u, err := user.Current()
	if err != nil || u == nil {
		return ""
	}
	name := strings.TrimSpace(u.Username)
	if idx := strings.LastIndexAny(name, `\/`); idx >= 0 {
		name = name[idx+1:]
	}
	return name
}

func shouldDropOSBootstrapUser(osUser, adminUser, rwUser, roUser string) bool {
	if osUser == "" || !safeOSUserRegex.MatchString(osUser) {
		return false
	}
	lower := strings.ToLower(osUser)
	switch lower {
	case "root", "mysql", "mariadb", "mysql.sys", "mysql.session", "mysql.infoschema", "mariadb.sys", "dbbox_admin", "dbbox_rw", "dbbox_ro":
		return false
	}
	if strings.EqualFold(osUser, adminUser) || strings.EqualFold(osUser, rwUser) || strings.EqualFold(osUser, roUser) {
		return false
	}
	if strings.HasPrefix(lower, "dbbox_") {
		return false
	}
	return true
}

// generatePerBootInitSQLCommon emits restart-only init SQL that NEVER creates
// any database (preserving intentional DROP DATABASE across restarts), while
// keeping _dbbox.meta owner_id and role grants reconciled.
func generatePerBootInitSQLCommon(
	inst sandbox.Instance,
	creds sandbox.Credentials,
	rwGlobalPrivs string,
) (string, error) {
	adminUser, rwUser, roUser, err := validateBootstrapInputs(inst, creds)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "INSERT INTO `_dbbox`.`meta` (`id`, `owner_id`) VALUES (1, '%s') ON DUPLICATE KEY UPDATE `owner_id` = '%s';\n", inst.OwnerID, inst.OwnerID)
	writeRoleSetupSQL(&b, inst, creds, adminUser, rwUser, roUser, rwGlobalPrivs)
	b.WriteString("FLUSH PRIVILEGES;\n")

	return b.String(), nil
}

// commandOutput captures bounded combined stdout/stderr and exit status from a
// subprocess drained concurrently to avoid Windows 4 KB pipe deadlocks.
type commandOutput struct {
	Stdout   string
	Stderr   string
	Combined string
	ExitCode int
}

func runCommandWithDrain(ctx context.Context, bin string, args []string, timeout time.Duration, extraEnv ...string) (commandOutput, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(append(os.Environ(), sandbox.LibraryPathEnv(bin)...), extraEnv...)
	sandbox.HideConsole(cmd)
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return commandOutput{ExitCode: -1}, fmt.Errorf("create stdout pipe for %q: %w", bin, err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = stdoutPipe.Close()
		return commandOutput{ExitCode: -1}, fmt.Errorf("create stderr pipe for %q: %w", bin, err)
	}

	if err := cmd.Start(); err != nil {
		_ = stdoutPipe.Close()
		_ = stderrPipe.Close()
		return commandOutput{ExitCode: -1}, err
	}

	var (
		outBuf  boundedOutputBuffer
		errBuf  boundedOutputBuffer
		combBuf boundedOutputBuffer
		combMu  sync.Mutex
		drainWG sync.WaitGroup
	)
	outBuf.limit = maxProbeOutputBytes
	errBuf.limit = maxProbeOutputBytes
	combBuf.limit = maxProbeOutputBytes

	drain := func(r io.Reader, dst *boundedOutputBuffer) {
		defer drainWG.Done()
		buf := make([]byte, 8192)
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				dst.Write(chunk)
				combMu.Lock()
				combBuf.Write(chunk)
				combMu.Unlock()
			}
			if rerr != nil {
				return
			}
		}
	}

	drainWG.Add(2)
	go drain(stdoutPipe, &outBuf)
	go drain(stderrPipe, &errBuf)

	drainWG.Wait()
	waitErr := cmd.Wait()

	res := commandOutput{
		Stdout:   outBuf.String(),
		Stderr:   errBuf.String(),
		Combined: combBuf.String(),
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
		if ctx.Err() != nil {
			return res, fmt.Errorf("%w (%v)", ctx.Err(), waitErr)
		}
		return res, waitErr
	}
	return res, nil
}

type boundedOutputBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *boundedOutputBuffer) Write(p []byte) {
	if b.limit <= 0 || len(p) == 0 {
		return
	}
	if len(p) >= b.limit {
		b.buf.Reset()
		b.buf.Write(p[len(p)-b.limit:])
		return
	}
	if b.buf.Len()+len(p) > b.limit {
		b.buf.Next(b.buf.Len() + len(p) - b.limit)
	}
	b.buf.Write(p)
}

func (b *boundedOutputBuffer) String() string {
	return b.buf.String()
}

// versionProbeResult stores parsed output from `mysqld/mariadbd --version`.
type versionProbeResult struct {
	Family  string // "mysql" | "mariadb"
	Version string // e.g. "8.4.4", "11.8.2"
	Raw     string
}

func probeBinaryVersion(ctx context.Context, binPath string) (versionProbeResult, error) {
	res, err := runCommandWithDrain(ctx, binPath, []string{"--version"}, versionProbeTimeout)
	if errors.Is(err, context.DeadlineExceeded) {
		return versionProbeResult{Raw: res.Combined}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("%q --version did not answer within %s", binPath, versionProbeTimeout),
			"a virus scanner may still be checking the new files; run the command again",
			nil,
		)
	}
	if err != nil {
		if diag := diagnosePlatformStartup(res.ExitCode, res.Combined, binPath); diag != nil {
			return versionProbeResult{Raw: res.Combined}, sandbox.NewExitErrorWithHint(
				sandbox.ExitRuntime,
				fmt.Sprintf("engine binary %q failed preflight probe: %s", binPath, diag.Summary),
				diag.Remediation,
				err,
			).Because(diag.Reason)
		}
		return versionProbeResult{Raw: res.Combined}, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("failed to execute %q --version (exit %d): %s", binPath, res.ExitCode, lastNonEmptyLine(res.Combined)),
			err,
		)
	}
	parsed, parseErr := parseVersionOutput(binPath, res.Combined)
	if parseErr != nil {
		return versionProbeResult{Raw: res.Combined}, parseErr
	}
	return parsed, nil
}

func parseVersionOutput(binPath, output string) (versionProbeResult, error) {
	trimmed := strings.TrimSpace(output)
	m := versionRegex.FindStringSubmatch(trimmed)
	if m == nil {
		return versionProbeResult{Raw: trimmed}, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("could not parse engine version from %q --version output: %q", binPath, lastNonEmptyLine(trimmed)),
			nil,
		)
	}

	lowerOut := strings.ToLower(trimmed)
	base := strings.ToLower(filepath.Base(binPath))
	family := "mysql"
	if strings.Contains(lowerOut, "mariadb") || strings.HasPrefix(base, "mariadbd") {
		family = "mariadb"
	}

	return versionProbeResult{
		Family:  family,
		Version: m[1],
		Raw:     trimmed,
	}, nil
}

func versionMatchesSpec(detectedVersion, requestedVersion string) bool {
	return sandbox.VersionMatches(detectedVersion, requestedVersion)
}

func findFirstRegularFile(candidates []string) (string, bool) {
	for _, p := range candidates {
		if p == "" {
			continue
		}
		fi, err := os.Stat(p)
		if err == nil && !fi.IsDir() {
			return p, true
		}
	}
	return "", false
}

func locateServerBinaryForOS(basedir, family, goos string) (string, bool) {
	if strings.TrimSpace(basedir) == "" {
		return "", false
	}
	var names []string
	switch family {
	case "mariadb":
		if goos == "windows" {
			names = []string{"mariadbd.exe", "mysqld.exe"}
		} else {
			names = []string{"mariadbd", "mysqld"}
		}
	case "mysql":
		if goos == "windows" {
			names = []string{"mysqld.exe"}
		} else {
			names = []string{"mysqld"}
		}
	default:
		if goos == "windows" {
			names = []string{"mariadbd.exe", "mysqld.exe"}
		} else {
			names = []string{"mariadbd", "mysqld"}
		}
	}

	subdirs := []string{"bin", "sbin", "libexec", ""}
	candidates := make([]string, 0, len(subdirs)*len(names))
	for _, sub := range subdirs {
		for _, name := range names {
			if sub == "" {
				candidates = append(candidates, filepath.Join(basedir, name))
			} else {
				candidates = append(candidates, filepath.Join(basedir, sub, name))
			}
		}
	}
	return findFirstRegularFile(candidates)
}

func locateAnyServerBinaryForOS(basedir, preferredFamily, goos string) (string, bool) {
	if p, ok := locateServerBinaryForOS(basedir, preferredFamily, goos); ok {
		return p, true
	}
	other := "mariadb"
	if preferredFamily == "mariadb" {
		other = "mysql"
	}
	return locateServerBinaryForOS(basedir, other, goos)
}

func locateClientBinaryForOS(basedir, family, goos string) (string, bool) {
	if strings.TrimSpace(basedir) == "" {
		return "", false
	}
	var names []string
	switch family {
	case "mariadb":
		if goos == "windows" {
			names = []string{"mariadb.exe", "mysql.exe"}
		} else {
			names = []string{"mariadb", "mysql"}
		}
	default:
		if goos == "windows" {
			names = []string{"mysql.exe"}
		} else {
			names = []string{"mysql"}
		}
	}
	subdirs := []string{"bin", ""}
	candidates := make([]string, 0, len(subdirs)*len(names))
	for _, sub := range subdirs {
		for _, name := range names {
			if sub == "" {
				candidates = append(candidates, filepath.Join(basedir, name))
			} else {
				candidates = append(candidates, filepath.Join(basedir, sub, name))
			}
		}
	}
	return findFirstRegularFile(candidates)
}

func basedirFromBinaryPath(binPath string) string {
	dir := filepath.Dir(filepath.Clean(binPath))
	base := strings.ToLower(filepath.Base(dir))
	if base == "bin" || base == "sbin" || base == "libexec" {
		return filepath.Dir(dir)
	}
	return dir
}

func seriesOfVersion(version string) string { return sandbox.VersionSeries(version) }

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func lastNonEmptyLine(s string) string {
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line != "" {
			return line
		}
	}
	return ""
}
