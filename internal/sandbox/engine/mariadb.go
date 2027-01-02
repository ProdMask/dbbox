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

	"github.com/ProdMask/dbbox/internal/sandbox"
)

const mariadbRWGlobalPrivs = "PROCESS, SLAVE MONITOR"

type mariadbDriver struct {
	goos              string
	euidFunc          func() int
	systemSearchPaths []string
}

func (d *mariadbDriver) effectiveGOOS() string {
	if d != nil && d.goos != "" {
		return d.goos
	}
	return runtime.GOOS
}

func (d *mariadbDriver) effectiveUID() int {
	if d != nil && d.euidFunc != nil {
		return d.euidFunc()
	}
	return os.Geteuid()
}

func (d *mariadbDriver) Family() string {
	return "mariadb"
}

func (d *mariadbDriver) ExpectedExeNames() []string {
	return []string{"mariadbd", "mariadbd.exe", "mysqld", "mysqld.exe"}
}

func (d *mariadbDriver) DetectSystemInstall(spec sandbox.EngineSpec) (string, bool) {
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

		binPath, ok := locateServerBinaryForOS(cleanDir, "mariadb", goos)
		if !ok {
			continue
		}
		probe, err := probeBinaryVersion(ctx, binPath)
		if err != nil || probe.Family != "mariadb" {
			continue
		}
		if !versionMatchesSpec(probe.Version, spec.Version) {
			continue
		}
		return cleanDir, true
	}
	return "", false
}

func (d *mariadbDriver) systemCandidateDirs(goos, series string) []string {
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
				filepath.Join("/opt/homebrew/opt", "mariadb@"+series),
				filepath.Join("/usr/local/opt", "mariadb@"+series),
			)
		}
		dirs = append(dirs,
			"/opt/homebrew/opt/mariadb",
			"/usr/local/opt/mariadb",
		)
	case "linux":
		for _, bin := range []string{"/usr/sbin/mariadbd", "/usr/bin/mariadbd", "/usr/libexec/mariadbd"} {
			if _, err := os.Stat(bin); err == nil {
				dirs = append(dirs, basedirFromBinaryPath(bin))
			}
		}
		dirs = append(dirs, "/usr/local/mariadb", "/opt/mariadb")
	case "windows":
		if series != "" {
			dirs = append(dirs, filepath.Join(`C:\Program Files`, "MariaDB "+series))
		}
		dirs = append(dirs,
			`C:\Program Files\MariaDB 11.8`,
			`C:\Program Files\MariaDB 10.11`,
		)
	}
	exeName := "mariadbd"
	if goos == "windows" {
		exeName = "mariadbd.exe"
	}
	if lp, err := exec.LookPath(exeName); err == nil {
		dirs = append(dirs, basedirFromBinaryPath(lp))
	}
	return dirs
}

func (d *mariadbDriver) ValidateHostCompat(inst sandbox.Instance, fsCaseSensitive bool) error {
	return validateHostCompatForOS(inst, fsCaseSensitive, d.effectiveGOOS())
}

func (d *mariadbDriver) buildInitTemplateCmd(basedir, tplDataDir string, cfg TemplateConfig) (string, []string, error) {
	goos := d.effectiveGOOS()
	if cfg.LCTN < 0 || cfg.LCTN > 2 {
		return "", nil, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid lower_case_table_names=%d", cfg.LCTN), nil)
	}

	if goos == "windows" {
		bin, ok := findFirstRegularFile([]string{
			filepath.Join(basedir, "bin", "mariadb-install-db.exe"),
			filepath.Join(basedir, "bin", "mysql_install_db.exe"),
			filepath.Join(basedir, "mariadb-install-db.exe"),
		})
		if !ok {
			return "", nil, sandbox.NewExitError(
				sandbox.ExitRuntime,
				fmt.Sprintf("mariadb-install-db.exe not found under basedir %q", basedir),
				nil,
			)
		}
		// Windows mariadb-install-db.exe does not accept --no-defaults.
		return bin, []string{"--datadir=" + tplDataDir}, nil
	}

	// Unix: probe scripts/mariadb-install-db first, then bin/mariadb-install-db.
	bin, ok := findFirstRegularFile([]string{
		filepath.Join(basedir, "scripts", "mariadb-install-db"),
		filepath.Join(basedir, "bin", "mariadb-install-db"),
		filepath.Join(basedir, "scripts", "mysql_install_db"),
		filepath.Join(basedir, "bin", "mysql_install_db"),
	})
	if !ok {
		return "", nil, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("mariadb-install-db not found in scripts/ or bin/ under basedir %q", basedir),
			nil,
		)
	}

	args := []string{
		"--no-defaults", // Strictly argv[1]
		"--basedir=" + basedir,
		"--datadir=" + tplDataDir,
		"--auth-root-authentication-method=normal",
		"--skip-test-db",
	}
	if d.effectiveUID() == 0 {
		args = append(args, "--user=root")
	}
	return bin, args, nil
}

func (d *mariadbDriver) InitGoldenTemplate(ctx context.Context, basedir, tplDataDir string, cfg TemplateConfig) error {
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
			fmt.Sprintf("MariaDB golden template initialization failed: %s", diag.Summary),
			diag.Remediation,
			runErr,
		).Because(diag.Reason)
	}
	return nil
}

func (d *mariadbDriver) BuildStartArgs(cfg StartConfig) (string, []string, error) {
	goos := d.effectiveGOOS()
	if strings.TrimSpace(cfg.BaseDir) == "" {
		return "", nil, sandbox.NewExitError(sandbox.ExitUsage, "mariadb basedir is required", nil)
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return "", nil, sandbox.NewExitError(sandbox.ExitUsage, "mariadb datadir is required", nil)
	}
	if strings.TrimSpace(cfg.TmpDir) == "" {
		return "", nil, sandbox.NewExitError(sandbox.ExitUsage, "mariadb tmpdir is required", nil)
	}
	if strings.TrimSpace(cfg.EmptyDir) == "" {
		return "", nil, sandbox.NewExitError(
			sandbox.ExitUsage,
			"mariadb empty directory is required for --secure-file-priv (MariaDB treats NULL as a literal directory name)",
			nil,
		)
	}
	if strings.TrimSpace(cfg.ErrorLogPath) == "" {
		return "", nil, sandbox.NewExitError(sandbox.ExitUsage, "mariadb error log path is required", nil)
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return "", nil, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid mariadb port %d", cfg.Port), nil)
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

	bin, ok := locateServerBinaryForOS(cfg.BaseDir, "mariadb", goos)
	if !ok {
		return "", nil, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("mariadbd binary not found under basedir %q", cfg.BaseDir),
			nil,
		)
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
		"--skip-log-bin",
		"--performance-schema=OFF",
		"--innodb-buffer-pool-size=" + ram,
		"--max-connections=" + defaultMaxConnections,
		"--innodb-flush-log-at-trx-commit=0",
		"--sync-binlog=0",
		"--max-allowed-packet=" + defaultMaxAllowedPacket,
		"--local-infile=0",
		"--secure-file-priv=" + cfg.EmptyDir, // Never NULL on MariaDB
		"--lower-case-table-names=" + strconv.Itoa(cfg.Inst.LCTN),
		"--default-time-zone=" + tz,
		"--log-warnings=2",
		// DATA DIRECTORY and INDEX DIRECTORY are ignored then: MariaDB asks for no
		// special right for them, so a dump could write outside the sandbox.
		"--skip-symbolic-links",
	}

	if strings.TrimSpace(cfg.Inst.SQLMode) != "" {
		args = append(args, "--sql-mode="+cfg.Inst.SQLMode)
	}
	if strings.TrimSpace(cfg.InitSQLPath) != "" {
		args = append(args, "--init-file="+cfg.InitSQLPath)
	}

	if goos != "windows" {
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

func (d *mariadbDriver) GenerateBootstrapSQL(inst sandbox.Instance, creds sandbox.Credentials) (string, error) {
	return generateBootstrapSQLCommon(inst, creds, mariadbRWGlobalPrivs)
}

func (d *mariadbDriver) GeneratePerBootInitSQL(inst sandbox.Instance, creds sandbox.Credentials) (string, error) {
	return generatePerBootInitSQLCommon(inst, creds, mariadbRWGlobalPrivs)
}

func (d *mariadbDriver) AdminDSN(host string, portNum int, socket string, creds sandbox.Credentials) string {
	user := firstNonEmpty(creds.AdminUser, "dbbox_admin")
	if strings.TrimSpace(socket) != "" {
		return fmt.Sprintf("%s:%s@unix(%s)/?parseTime=true", user, creds.AdminPassword, socket)
	}
	h := firstNonEmpty(host, "127.0.0.1")
	return fmt.Sprintf("%s:%s@tcp(%s:%d)/?parseTime=true", user, creds.AdminPassword, h, portNum)
}

func (d *mariadbDriver) FormatDSN(
	inst sandbox.Instance,
	host string,
	portNum int,
	creds sandbox.Credentials,
	role sandbox.Role,
	format string,
	withPassword bool,
) (string, error) {
	return formatDSNCommon("mariadb", inst, host, portNum, creds, role, format, withPassword)
}

func (d *mariadbDriver) VerifyOwnership(ctx context.Context, db *sql.DB, expectedDataDir, expectedOwnerID string) error {
	return verifyOwnershipCommon(ctx, db, expectedDataDir, expectedOwnerID)
}

func (d *mariadbDriver) QuiesceAndShutdown(ctx context.Context, db *sql.DB, fast bool) error {
	return quiesceAndShutdownCommon(ctx, db, fast)
}

func (d *mariadbDriver) ClassifyStartupError(exitCode int, errorLogTail string) *sandbox.DiagnosedError {
	return classifyStartupErrorCommon(exitCode, errorLogTail)
}

func (d *mariadbDriver) ClientBinary(basedir string) (string, bool) {
	return locateClientBinaryForOS(basedir, "mariadb", d.effectiveGOOS())
}
