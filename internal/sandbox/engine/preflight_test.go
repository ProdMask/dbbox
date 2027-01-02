package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

const (
	osDebian12 = "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n"
	osDebian13 = "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n"
	osUbuntu22 = "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\nUBUNTU_CODENAME=jammy\n"
	osUbuntu26 = "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\nUBUNTU_CODENAME=resolute\n"
	osMint21   = "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"21.3\"\nVERSION_CODENAME=virginia\nUBUNTU_CODENAME=jammy\n"
	osMint22   = "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22\"\nVERSION_CODENAME=wilma\nUBUNTU_CODENAME=noble\n"
	osFedora   = "ID=fedora\nVERSION_ID=43\n"
	osRocky9   = "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"\n"
	osArch     = "ID=arch\n"
	osManjaro  = "ID=manjaro\nID_LIKE=arch\n"
	osSUSE     = "ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\n"
)

func TestDiagnoseLinux_NamesAllLibrariesAndTheirPackages(t *testing.T) {
	const missing = "mysqld: error while loading shared libraries: libaio.so.1: cannot open shared object file: No such file or directory\n" +
		"libaio.so.1 => not found\n\tlibnuma.so.1 => not found\n"
	for _, tc := range []struct{ name, output, osRelease, want string }{
		{"Debian 13", missing, osDebian13, "apt-get install -y libaio1t64 libnuma1"},
		{"Debian 12", missing, osDebian12, "apt-get install -y libaio1 libnuma1"},
		{"Ubuntu 22.04", missing, osUbuntu22, "apt-get install -y libaio1 libnuma1"},
		{"Ubuntu 26.04", missing, osUbuntu26, "apt-get install -y libaio1t64 libnuma1"},
		{"Mint 21", missing, osMint21, "apt-get install -y libaio1 libnuma1"},
		{"Mint 22", missing, osMint22, "apt-get install -y libaio1t64 libnuma1"},
		{"Fedora", missing, osFedora, "dnf install -y libaio numactl-libs"},
		{"Rocky", missing, osRocky9, "dnf install -y libaio numactl-libs"},
		{"Arch", missing, osArch, "pacman -S --needed libaio numactl"},
		{"Manjaro", missing, osManjaro, "pacman -S --needed libaio numactl"},
		{"openSUSE", missing, osSUSE, "zypper install -y libaio1 libnuma1"},
		{"client", "libncurses.so.5 => not found\nlibtinfo.so.5 => not found", osSUSE, "zypper install -y libncurses6"},
		{"Fedora libcrypt", "mariadbd: error while loading shared libraries: libcrypt.so.1: cannot open shared object file: No such file", osFedora, "dnf install -y libxcrypt-compat"},
		{"no package known", "mysqld: error while loading shared libraries: libodd.so.7: cannot open shared object file: No such file", osDebian13, "contain libodd.so.7"},
		{"system not known", missing, "ID=void\n", "contain libaio.so.1, libnuma.so.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := DiagnoseLinuxOutput(127, tc.output, tc.osRelease)
			if d == nil || d.Reason != sandbox.ReasonMissingLibrary {
				t.Fatalf("got %+v", d)
			}
			for _, lib := range parseMissingLibraries(tc.output) {
				if !strings.Contains(d.Summary, lib) {
					t.Errorf("summary %q does not name %s", d.Summary, lib)
				}
			}
			if !strings.HasSuffix(d.Remediation, tc.want) {
				t.Errorf("remediation %q, want %q at the end", d.Remediation, tc.want)
			}
		})
	}
}

func TestParseMissingLibraries(t *testing.T) {
	for output, want := range map[string][]string{
		"\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007)\n\tlibaio.so.1 => not found\n": {"libaio.so.1"},
		// Not missing: the file is there, but cannot be used.
		"mysqld: error while loading shared libraries: libcrypto.so.3: cannot enable executable stack as shared object requires: Permission denied": nil,
		// A plugin that the running server could not load.
		"[Warning] mariadbd: Can't open shared library '/e/lib/plugin/auth_pam.so' (errno: 0, libpam.so.0: cannot open shared object file)": nil,
	} {
		if got := parseMissingLibraries(output); !slices.Equal(got, want) {
			t.Errorf("%q: got %q, want %q", output, got, want)
		}
	}
}

func TestDiagnoseDarwin_CurrentLoaderMessage(t *testing.T) {
	out := "dyld[1234]: Library not loaded: @loader_path/../lib/libssl.3.dylib\n  Referenced from: /e/bin/mysqld"
	if d := DiagnoseDarwinOutput(134, out, "/e/bin/mysqld", false); d == nil || d.Reason != sandbox.ReasonMissingLibrary {
		t.Fatalf("got %+v", d)
	}
}
