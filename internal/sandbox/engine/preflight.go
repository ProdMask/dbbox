package engine

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ProdMask/dbbox/internal/sandbox"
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
	// Codename is the release of the Debian or Ubuntu that the distribution is
	// built on ("noble" for Linux Mint 22), or else its own.
	Codename string
}

// ParseOSRelease parses Linux /etc/os-release content into LinuxDistroInfo.
func ParseOSRelease(content string) LinuxDistroInfo {
	var info LinuxDistroInfo
	var baseCodename string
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
		case "UBUNTU_CODENAME", "DEBIAN_CODENAME":
			baseCodename = strings.ToLower(val)
		}
	}
	if baseCodename != "" {
		info.Codename = baseCodename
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

func (d LinuxDistroInfo) isArchFamily() bool {
	return d.ID == "arch" || strings.Contains(d.IDLike, "arch")
}

func (d LinuxDistroInfo) isSUSEFamily() bool {
	return strings.Contains(d.ID, "suse") || strings.Contains(d.IDLike, "suse") || d.ID == "sles"
}

// usesT64Names reports whether the release has the packages that were renamed
// for the 64-bit time type (libaio1t64): Ubuntu 24.04, Debian 13 and newer.
func (d LinuxDistroInfo) usesT64Names() bool {
	switch d.Codename {
	case "bionic", "focal", "jammy", "kinetic", "lunar", "mantic", "buster", "bullseye", "bookworm":
		return false
	case "":
		major := leadingMajorInt(d.VersionID)
		return d.ID == "ubuntu" && major >= 24 || d.ID == "debian" && major >= 13
	}
	return true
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

// libraryPackage names the package that contains a library, per distribution.
type libraryPackage struct{ debian, debianT64, rhel, arch, suse string }

// The version 5 ncurses names point at packages with version 6: many systems no
// longer have version 5, and dbbox links version 6 in its place.
var libraryPackages = map[string]libraryPackage{
	"libaio.so.1":     {"libaio1", "libaio1t64", "libaio", "libaio", "libaio1"},
	"libnuma.so.1":    {"libnuma1", "libnuma1", "numactl-libs", "numactl", "libnuma1"},
	"libncurses.so.5": {"libncurses6", "libncurses6", "ncurses-libs", "ncurses", "libncurses6"},
	"libncurses.so.6": {"libncurses6", "libncurses6", "ncurses-libs", "ncurses", "libncurses6"},
	"libtinfo.so.5":   {"libtinfo6", "libtinfo6", "ncurses-libs", "ncurses", "libncurses6"},
	"libtinfo.so.6":   {"libtinfo6", "libtinfo6", "ncurses-libs", "ncurses", "libncurses6"},
	"libsystemd.so.0": {"libsystemd0", "libsystemd0", "systemd-libs", "systemd-libs", "libsystemd0"},
	"libcrypt.so.1":   {"libcrypt1", "libcrypt1", "libxcrypt-compat", "libxcrypt-compat", "libcrypt1"},
	"libssl.so.3":     {"libssl3", "libssl3t64", "openssl-libs", "openssl", "libopenssl3"},
	"libcrypto.so.3":  {"libssl3", "libssl3t64", "openssl-libs", "openssl", "libopenssl3"},
	"libpcre2-8.so.0": {"libpcre2-8-0", "libpcre2-8-0", "pcre2", "pcre2", "libpcre2-8-0"},
	"libcurl.so.4":    {"libcurl4", "libcurl4t64", "libcurl", "curl", "libcurl4"},
	"libstdc++.so.6":  {"libstdc++6", "libstdc++6", "libstdc++", "gcc-libs", "libstdc++6"},
	"libgcc_s.so.1":   {"libgcc-s1", "libgcc-s1", "libgcc", "gcc-libs", "libgcc_s1"},
}

var missingLibraryPattern = regexp.MustCompile(`(?m)error while loading shared libraries: ([^\s:]+)(?:: cannot open|\s*$)|^\s*(\S+) => not found|^\s*(lib[^\s:]+): cannot open shared object file`)

// parseMissingLibraries returns each library once that the Linux loader (or its
// list mode, "libaio.so.1 => not found") reports as missing.
func parseMissingLibraries(output string) []string {
	var libs []string
	for _, m := range missingLibraryPattern.FindAllStringSubmatch(output, -1) {
		if lib := m[1] + m[2] + m[3]; !slices.Contains(libs, lib) {
			libs = append(libs, lib)
		}
	}
	return libs
}

func installCommand(libs []string, distro LinuxDistroInfo) string {
	var command string
	var pick func(libraryPackage) string
	switch {
	case distro.isDebianFamily():
		command = "sudo apt-get update && sudo apt-get install -y"
		pick = func(p libraryPackage) string {
			if distro.usesT64Names() {
				return p.debianT64
			}
			return p.debian
		}
	case distro.isRHELFamily():
		command, pick = "sudo dnf install -y", func(p libraryPackage) string { return p.rhel }
	case distro.isArchFamily():
		command, pick = "sudo pacman -S --needed", func(p libraryPackage) string { return p.arch }
	case distro.isSUSEFamily():
		command, pick = "sudo zypper install -y", func(p libraryPackage) string { return p.suse }
	}
	var packages, unknown []string
	for _, lib := range libs {
		p, known := libraryPackages[lib]
		if !known || command == "" {
			unknown = append(unknown, lib)
		} else if !slices.Contains(packages, pick(p)) {
			packages = append(packages, pick(p))
		}
	}
	var parts []string
	if len(packages) > 0 {
		parts = append(parts, "run: "+command+" "+strings.Join(packages, " "))
	}
	if len(unknown) > 0 {
		parts = append(parts, "install the packages of this system that contain "+strings.Join(unknown, ", "))
	}
	return strings.Join(parts, "; and ")
}

// DiagnoseLinuxOutput inspects Linux dynamic linker / loader error output and
// returns a structured DiagnosedError that names all missing libraries and the
// command that installs them on this distribution.
func DiagnoseLinuxOutput(exitCode int, output, osReleaseContent string) *sandbox.DiagnosedError {
	if output == "" {
		return nil
	}
	lower := strings.ToLower(output)

	if libs := parseMissingLibraries(output); len(libs) > 0 {
		return &sandbox.DiagnosedError{
			Reason:      sandbox.ReasonMissingLibrary,
			Retryable:   false,
			Summary:     "missing shared libraries: " + strings.Join(libs, ", "),
			Remediation: installCommand(libs, ParseOSRelease(osReleaseContent)),
		}
	}

	if strings.Contains(output, "GLIBC_") && (strings.Contains(lower, "not found") || strings.Contains(lower, "version")) {
		return &sandbox.DiagnosedError{
			Reason:      sandbox.ReasonMissingLibrary,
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
			Retryable:   false,
			Summary:     fmt.Sprintf("macOS Gatekeeper quarantined the database binary (exit %d)", exitCode),
			Remediation: fmt.Sprintf("inspect and clear quarantine manually if you trust this engine directory: xattr -dr com.apple.quarantine %s", filepath.Clean(dirHint)),
		}
	}

	if strings.Contains(lower, "dyld") && strings.Contains(lower, "library not loaded") {
		return &sandbox.DiagnosedError{
			Reason:      sandbox.ReasonMissingLibrary,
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
			Reason:      sandbox.ReasonMissingLibrary,
			Retryable:   false,
			Summary:     fmt.Sprintf("database binary failed to start on Windows due to missing runtime DLL (exit 0x%08X)", codeU32),
			Remediation: "install the Microsoft Visual C++ 2015-2022 Redistributable (x64): https://aka.ms/vs/17/release/vc_redist.x64.exe",
		}
	}
	return nil
}
