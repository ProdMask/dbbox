package engine

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

const (
	winStatusDLLNotFound        uint32 = 0xC0000135 // STATUS_DLL_NOT_FOUND (-1073741515)
	winStatusInvalidImageFormat uint32 = 0xC000007B // STATUS_INVALID_IMAGE_FORMAT (-1073741701)
)

// LinuxDistroInfo describes parsed fields from /etc/os-release.
type LinuxDistroInfo struct {
	ID        string
	IDLike    string
	VersionID string
	Codename  string
}

// ParseOSRelease parses Linux /etc/os-release content into LinuxDistroInfo.
func ParseOSRelease(content string) LinuxDistroInfo {
	var info LinuxDistroInfo
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		switch key {
		case "ID":
			info.ID = strings.ToLower(val)
		case "ID_LIKE":
			info.IDLike = strings.ToLower(val)
		case "VERSION_ID":
			info.VersionID = val
		case "VERSION_CODENAME":
			info.Codename = strings.ToLower(val)
		}
	}
	return info
}

func (d LinuxDistroInfo) isDebianFamily() bool {
	return d.ID == "ubuntu" || d.ID == "debian" || strings.Contains(d.IDLike, "debian") || strings.Contains(d.IDLike, "ubuntu")
}

func (d LinuxDistroInfo) isRHELFamily() bool {
	return d.ID == "fedora" || d.ID == "rhel" || d.ID == "centos" || d.ID == "rocky" || d.ID == "almalinux" ||
		strings.Contains(d.IDLike, "rhel") || strings.Contains(d.IDLike, "fedora")
}

func (d LinuxDistroInfo) isAlpine() bool {
	return d.ID == "alpine"
}

// usesLibaioT64 reports whether the distro transitioned libaio1 to libaio1t64
// (Ubuntu 24.04+ and Debian 13/trixie+).
func (d LinuxDistroInfo) usesLibaioT64() bool {
	if d.ID == "ubuntu" {
		if major := leadingMajorInt(d.VersionID); major >= 24 {
			return true
		}
		if d.Codename == "noble" || d.Codename == "oracular" || d.Codename == "plucky" {
			return true
		}
		return false
	}
	if d.ID == "debian" {
		if major := leadingMajorInt(d.VersionID); major >= 13 {
			return true
		}
		if d.Codename == "trixie" || d.Codename == "forky" || d.Codename == "sid" {
			return true
		}
		return false
	}
	return false
}

func leadingMajorInt(ver string) int {
	ver = strings.TrimSpace(ver)
	if ver == "" {
		return 0
	}
	parts := strings.SplitN(ver, ".", 2)
	n, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0
	}
	return n
}

// DiagnoseLinuxOutput inspects Linux dynamic linker / loader error output and
// returns a structured DiagnosedError with distro-accurate package remediation.
func DiagnoseLinuxOutput(exitCode int, output, osReleaseContent string) *sandbox.DiagnosedError {
	if output == "" {
		return nil
	}
	distro := ParseOSRelease(osReleaseContent)
	lower := strings.ToLower(output)

	if strings.Contains(lower, "libaio.so.1") {
		var remediation string
		switch {
		case distro.isRHELFamily():
			remediation = "install libaio: sudo dnf install -y libaio"
		case distro.isAlpine():
			remediation = "install libaio: apk add libaio"
		case distro.usesLibaioT64():
			remediation = "install libaio1t64 (Ubuntu 24.04+/Debian 13+): sudo apt-get update && sudo apt-get install -y libaio1t64"
		default:
			remediation = "install libaio1 (or libaio1t64 on Ubuntu 24.04+/Debian 13+): sudo apt-get update && sudo apt-get install -y libaio1"
		}
		return &sandbox.DiagnosedError{
			Code:        "MISSING_LIB",
			Retryable:   false,
			Summary:     "missing shared library libaio.so.1 required by database server",
			Remediation: remediation,
		}
	}

	if strings.Contains(lower, "libsystemd.so.0") {
		var remediation string
		switch {
		case distro.isRHELFamily():
			remediation = "install systemd-libs (required by MariaDB linux-systemd tarballs): sudo dnf install -y systemd-libs"
		default:
			remediation = "install libsystemd0 (required by MariaDB linux-systemd tarballs in minimal containers): sudo apt-get update && sudo apt-get install -y libsystemd0"
		}
		return &sandbox.DiagnosedError{
			Code:        "MISSING_LIB",
			Retryable:   false,
			Summary:     "missing shared library libsystemd.so.0 required by database server",
			Remediation: remediation,
		}
	}

	if strings.Contains(lower, "libncurses") || strings.Contains(lower, "libtinfo") {
		var remediation string
		switch {
		case distro.isRHELFamily():
			remediation = "install ncurses compatibility libraries: sudo dnf install -y ncurses-compat-libs"
		case distro.isAlpine():
			remediation = "install ncurses libraries: apk add ncurses-libs"
		default:
			remediation = "install libncurses/libtinfo: sudo apt-get update && sudo apt-get install -y libncurses6 libtinfo6"
		}
		return &sandbox.DiagnosedError{
			Code:        "MISSING_LIB",
			Retryable:   false,
			Summary:     "missing shared library libncurses/libtinfo required by database binary",
			Remediation: remediation,
		}
	}

	if strings.Contains(lower, "libnuma.so.1") {
		var remediation string
		switch {
		case distro.isRHELFamily():
			remediation = "install numactl-libs: sudo dnf install -y numactl-libs"
		default:
			remediation = "install libnuma1: sudo apt-get update && sudo apt-get install -y libnuma1"
		}
		return &sandbox.DiagnosedError{
			Code:        "MISSING_LIB",
			Retryable:   false,
			Summary:     "missing shared library libnuma.so.1 required by database server",
			Remediation: remediation,
		}
	}

	if strings.Contains(output, "GLIBC_") && (strings.Contains(lower, "not found") || strings.Contains(lower, "version")) {
		return &sandbox.DiagnosedError{
			Code:        "GLIBC_MISMATCH",
			Retryable:   false,
			Summary:     fmt.Sprintf("host glibc is too old for the engine binary (exit %d): %s", exitCode, lastNonEmptyLine(output)),
			Remediation: "upgrade to a glibc 2.28+ base image (e.g., Ubuntu 22.04+/Debian 11+) or supply a host-built engine via --engine-dir <path>",
		}
	}

	return nil
}

// DiagnoseDarwinOutput inspects macOS quarantine state and dyld/Gatekeeper
// errors, returning exact xattr remediation without bypassing Gatekeeper.
func DiagnoseDarwinOutput(exitCode int, output, targetPath string, hasQuarantine bool) *sandbox.DiagnosedError {
	lower := strings.ToLower(output)
	dirHint := targetPath
	if dirHint != "" {
		dirHint = basedirFromBinaryPath(dirHint)
	} else {
		dirHint = "<engine-dir>"
	}

	if hasQuarantine ||
		strings.Contains(lower, "com.apple.quarantine") ||
		strings.Contains(lower, "cannot be opened because the developer cannot be verified") ||
		strings.Contains(lower, "malware") ||
		(strings.Contains(lower, "killed: 9") && strings.Contains(lower, "quarantine")) {
		return &sandbox.DiagnosedError{
			Code:        "QUARANTINE",
			Retryable:   false,
			Summary:     fmt.Sprintf("macOS Gatekeeper quarantined the database binary (exit %d)", exitCode),
			Remediation: fmt.Sprintf("inspect and clear quarantine manually if you trust this engine directory: xattr -dr com.apple.quarantine %s", filepath.Clean(dirHint)),
		}
	}

	if strings.Contains(lower, "dyld:") && strings.Contains(lower, "library not loaded") {
		return &sandbox.DiagnosedError{
			Code:        "MISSING_LIB",
			Retryable:   false,
			Summary:     fmt.Sprintf("macOS dynamic linker failed to load a required library: %s", lastNonEmptyLine(output)),
			Remediation: "ensure the full engine directory (including lib/) is intact or reinstall via Homebrew",
		}
	}

	return nil
}

// DiagnoseWindowsExit inspects Windows NTSTATUS exit codes (0xC0000135 /
// 0xC000007B) and VC++ runtime error text, returning Visual C++ Redistributable
// remediation.
func DiagnoseWindowsExit(exitCode int, output string) *sandbox.DiagnosedError {
	codeU32 := uint32(exitCode)
	lower := strings.ToLower(output)

	if codeU32 == winStatusDLLNotFound ||
		codeU32 == winStatusInvalidImageFormat ||
		strings.Contains(lower, "0xc0000135") ||
		strings.Contains(lower, "0xc000007b") ||
		strings.Contains(lower, "vcruntime140") ||
		strings.Contains(lower, "msvcp140") {
		return &sandbox.DiagnosedError{
			Code:        "VCRUNTIME",
			Retryable:   false,
			Summary:     fmt.Sprintf("database binary failed to start on Windows due to missing runtime DLL (exit 0x%08X)", codeU32),
			Remediation: "install the Microsoft Visual C++ 2015-2022 Redistributable (x64): https://aka.ms/vs/17/release/vc_redist.x64.exe",
		}
	}
	return nil
}
