package engine

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

const (
	mysqlRWGlobalPrivs  = "PROCESS, REPLICATION CLIENT"
	templateInitTimeout = 5 * time.Minute
)

type mysqlDriver struct {
	goos              string
	euidFunc          func() int
	systemSearchPaths []string
}

func (d *mysqlDriver) effectiveGOOS() string {
	if d != nil && d.goos != "" {
		return d.goos
	}
	return runtime.GOOS
}

func (d *mysqlDriver) effectiveUID() int {
	if d != nil && d.euidFunc != nil {
		return d.euidFunc()
	}
	return os.Geteuid()
}

func (d *mysqlDriver) Family() string {
	return "mysql"
}

func (d *mysqlDriver) ExpectedExeNames() []string {
	return []string{"mysqld", "mysqld.exe"}
}

func (d *mysqlDriver) DetectSystemInstall(spec sandbox.EngineSpec) (string, bool) {
	goos := d.effectiveGOOS()
	series := seriesOfVersion(spec.Version)
	candidates := d.systemCandidateDirs(goos, series)

	ctx, cancel := context.WithTimeout(context.Background(), versionProbeTimeout)
	defer cancel()

	seen := make(map[string]struct{}, len(candidates))
	for _, dir := range candidates {
		if dir == "" {
			continue
		}
		cleanDir := filepath.Clean(dir)
		if _, dup := seen[cleanDir]; dup {
			continue
		}
		seen[cleanDir] = struct{}{}

		binPath, ok := locateServerBinaryForOS(cleanDir, "mysql", goos)
		if !ok {
			continue
		}
		probe, err := probeBinaryVersion(ctx, binPath)
		if err != nil || probe.Family != "mysql" {
			continue
		}
		if !versionMatchesSpec(probe.Version, spec.Version) {
			continue
		}
		return cleanDir, true
	}
	return "", false
}

func (d *mysqlDriver) systemCandidateDirs(goos, series string) []string {
	if len(d.systemSearchPaths) > 0 {
		return append([]string(nil), d.systemSearchPaths...)
	}
	if !SearchInstalled {
		return nil
	}
	var dirs []string
	switch goos {
	case "darwin":
		if series != "" {
			dirs = append(dirs,
				filepath.Join("/opt/homebrew/opt", "mysql@"+series),
				filepath.Join("/usr/local/opt", "mysql@"+series),
			)
		}
		dirs = append(dirs,
			"/opt/homebrew/opt/mysql",
			"/usr/local/opt/mysql",
			"/usr/local/mysql",
		)
	case "linux":
		for _, bin := range []string{"/usr/sbin/mysqld", "/usr/bin/mysqld", "/usr/libexec/mysqld"} {
			if _, err := os.Stat(bin); err == nil {
				dirs = append(dirs, basedirFromBinaryPath(bin))
			}
		}
		dirs = append(dirs, "/usr/local/mysql")
	case "windows":
		if series != "" {
			dirs = append(dirs, filepath.Join(`C:\Program Files\MySQL`, "MySQL Server "+series))
		}
		dirs = append(dirs,
			`C:\Program Files\MySQL\MySQL Server 8.4`,
			`C:\Program Files\MySQL\MySQL Server 8.0`,
		)
	}
	exeName := "mysqld"
	if goos == "windows" {
		exeName = "mysqld.exe"
	}
	if lp, err := exec.LookPath(exeName); err == nil {
		dirs = append(dirs, basedirFromBinaryPath(lp))
	}
	return dirs
}

func (d *mysqlDriver) ValidateHostCompat(inst sandbox.Instance, fsCaseSensitive bool) error {
	return validateHostCompatForOS(inst, fsCaseSensitive, d.effectiveGOOS())
}

func (d *mysqlDriver) buildInitTemplateCmd(basedir, tplDataDir string, cfg TemplateConfig) (string, []string, error) {
	goos := d.effectiveGOOS()
	if cfg.LCTN < 0 || cfg.LCTN > 2 {
		return "", nil, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid lower_case_table_names=%d", cfg.LCTN), nil)
	}
	bin, ok := locateServerBinaryForOS(basedir, "mysql", goos)
	if !ok {
		return "", nil, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("mysqld binary not found under basedir %q", basedir),
			nil,
		)
	}

	if err := plainPaths(&basedir, &tplDataDir); err != nil {
		return "", nil, err
	}

	args := []string{
		"--no-defaults", // Strictly argv[1]
		"--initialize-insecure",
		"--basedir=" + basedir,
		"--datadir=" + tplDataDir,
		"--lower-case-table-names=" + strconv.Itoa(cfg.LCTN),
	}
	if mysqlUsesLegacyLogFileSize(cfg.Version) {
		args = append(args, "--innodb-log-file-size=32M")
	} else {
		args = append(args, "--innodb-redo-log-capacity=64M")
	}
	if goos != "windows" && d.effectiveUID() == 0 {
		args = append(args, "--user=root")
	}
	return bin, args, nil
}

func (d *mysqlDriver) InitGoldenTemplate(ctx context.Context, basedir, tplDataDir string, cfg TemplateConfig) error {
	bin, args, err := d.buildInitTemplateCmd(basedir, tplDataDir, cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(tplDataDir, 0o700); err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("create golden template datadir %q", tplDataDir), err)
	}

	out, runErr := runCommandWithDrain(ctx, bin, args, templateInitTimeout)
	if runErr != nil {
		diag := d.ClassifyStartupError(out.ExitCode, out.Combined)
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("MySQL golden template initialization failed: %s", diag.Summary),
			diag.Remediation,
			runErr,
		).Because(diag.Reason)
	}
	return nil
}

func (d *mysqlDriver) BuildStartArgs(cfg StartConfig) (string, []string, error) {
	goos := d.effectiveGOOS()
	if strings.TrimSpace(cfg.BaseDir) == "" {
		return "", nil, sandbox.NewExitError(sandbox.ExitUsage, "mysql basedir is required", nil)
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return "", nil, sandbox.NewExitError(sandbox.ExitUsage, "mysql datadir is required", nil)
	}
	if strings.TrimSpace(cfg.TmpDir) == "" {
		return "", nil, sandbox.NewExitError(sandbox.ExitUsage, "mysql tmpdir is required", nil)
	}
	if strings.TrimSpace(cfg.ErrorLogPath) == "" {
		return "", nil, sandbox.NewExitError(sandbox.ExitUsage, "mysql error log path is required", nil)
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return "", nil, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid mysql port %d", cfg.Port), nil)
	}
	if cfg.Inst.LCTN < 0 || cfg.Inst.LCTN > 2 {
		return "", nil, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid lower_case_table_names=%d", cfg.Inst.LCTN), nil)
	}

	ram := firstNonEmpty(cfg.Inst.RAM, defaultRAMSize)
	if _, err := sandbox.ValidateRAMSize(ram); err != nil {
		return "", nil, err
	}
	tz := firstNonEmpty(cfg.Inst.Timezone, defaultTimezone)
	if err := sandbox.ValidateTimezone(tz); err != nil {
		return "", nil, err
	}

	bin, ok := locateServerBinaryForOS(cfg.BaseDir, "mysql", goos)
	if !ok {
		return "", nil, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("mysqld binary not found under basedir %q", cfg.BaseDir),
			nil,
		)
	}

	if err := plainPaths(&cfg.BaseDir, &cfg.DataDir, &cfg.TmpDir, &cfg.ErrorLogPath, &cfg.InitSQLPath); err != nil {
		return "", nil, err
	}

	args := []string{
		"--no-defaults", // Strictly argv[1]
		"--basedir=" + cfg.BaseDir,
		"--bind-address=127.0.0.1",
		"--port=" + strconv.Itoa(cfg.Port),
		"--datadir=" + cfg.DataDir,
		"--tmpdir=" + cfg.TmpDir,
		"--log-error=" + cfg.ErrorLogPath,
		"--skip-name-resolve",
		"--mysqlx=OFF",
		"--skip-log-bin",
		"--performance-schema=OFF",
		"--innodb-buffer-pool-size=" + ram,
		"--max-connections=" + defaultMaxConnections,
		"--innodb-flush-log-at-trx-commit=0",
		"--sync-binlog=0",
		"--max-allowed-packet=" + defaultMaxAllowedPacket,
		"--local-infile=0",
		"--secure-file-priv=NULL",
		"--lower-case-table-names=" + strconv.Itoa(cfg.Inst.LCTN),
		"--default-time-zone=" + tz,
		"--log-error-verbosity=2",
	}

	if mysqlUsesLegacyLogFileSize(cfg.Inst.Version) {
		args = append(args, "--innodb-log-file-size=32M")
	} else {
		args = append(args, "--innodb-redo-log-capacity=64M")
	}

	if strings.TrimSpace(cfg.Inst.SQLMode) != "" {
		args = append(args, "--sql-mode="+cfg.Inst.SQLMode)
	}
	if strings.TrimSpace(cfg.InitSQLPath) != "" {
		args = append(args, "--init-file="+cfg.InitSQLPath)
	}

	if goos == "windows" {
		// Strictly Windows-only: prevents MySQL 8.0/8.4 from spawning a second
		// monitor mysqld.exe process.
		args = append(args, "--no-monitor")
	} else {
		if strings.TrimSpace(cfg.SocketPath) != "" {
			args = append(args, "--socket="+cfg.SocketPath)
		}
		uid := d.effectiveUID()
		if cfg.UID != nil {
			uid = *cfg.UID
		}
		if uid == 0 {
			args = append(args, "--user=root")
		}
	}

	return bin, args, nil
}

// plainPaths gives the paths for mysqld a form that it can open. The program
// file itself is opened by the system and keeps its path.
func plainPaths(paths ...*string) error {
	for _, p := range paths {
		plain, err := sandbox.PlainPath(*p)
		if err != nil {
			return err
		}
		*p = plain
	}
	return nil
}

func (d *mysqlDriver) GenerateBootstrapSQL(inst sandbox.Instance, creds sandbox.Credentials) (string, error) {
	return generateBootstrapSQLCommon(inst, creds, mysqlRWGlobalPrivs)
}

func (d *mysqlDriver) GeneratePerBootInitSQL(inst sandbox.Instance, creds sandbox.Credentials) (string, error) {
	return generatePerBootInitSQLCommon(inst, creds, mysqlRWGlobalPrivs)
}

func (d *mysqlDriver) AdminDSN(host string, portNum int, socket string, creds sandbox.Credentials) string {
	user := firstNonEmpty(creds.AdminUser, "dbbox_admin")
	if strings.TrimSpace(socket) != "" {
		return fmt.Sprintf("%s:%s@unix(%s)/?parseTime=true", user, creds.AdminPassword, socket)
	}
	h := firstNonEmpty(host, "127.0.0.1")
	return fmt.Sprintf("%s:%s@tcp(%s:%d)/?tls=skip-verify&parseTime=true", user, creds.AdminPassword, h, portNum)
}

func (d *mysqlDriver) FormatDSN(
	inst sandbox.Instance,
	host string,
	portNum int,
	creds sandbox.Credentials,
	role sandbox.Role,
	format string,
	withPassword bool,
) (string, error) {
	return formatDSNCommon("mysql", inst, host, portNum, creds, role, format, withPassword)
}

func (d *mysqlDriver) VerifyOwnership(ctx context.Context, db *sql.DB, expectedDataDir, expectedOwnerID string) error {
	return verifyOwnershipCommon(ctx, db, expectedDataDir, expectedOwnerID)
}

func (d *mysqlDriver) QuiesceAndShutdown(ctx context.Context, db *sql.DB, fast bool) error {
	return quiesceAndShutdownCommon(ctx, db, fast)
}

func (d *mysqlDriver) ClassifyStartupError(exitCode int, errorLogTail string) *sandbox.DiagnosedError {
	return classifyStartupErrorCommon(exitCode, errorLogTail)
}

func (d *mysqlDriver) ClientBinary(basedir string) (string, bool) {
	return locateClientBinaryForOS(basedir, "mysql", d.effectiveGOOS())
}

// mysqlUsesLegacyLogFileSize reports whether version explicitly falls below
// MySQL 8.0.30, where --innodb-redo-log-capacity was not yet introduced.
func mysqlUsesLegacyLogFileSize(version string) bool {
	parts := strings.Split(strings.TrimSpace(version), ".")
	if len(parts) < 3 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	patch, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	return major == 8 && minor == 0 && patch < 30
}
