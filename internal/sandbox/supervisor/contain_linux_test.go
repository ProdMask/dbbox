//go:build linux

package supervisor

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func noNewPrivs(t *testing.T, pid int) string {
	t.Helper()
	status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		if v, ok := strings.CutPrefix(line, "NoNewPrivs:"); ok {
			return strings.TrimSpace(v)
		}
	}
	t.Skip("kernel does not report NoNewPrivs")
	return ""
}

// Packaged servers carry a file capability. Unless it is ignored, the kernel
// drops the parent death signal and hides /proc/<pid>/exe.
func TestServerGetsNoFileCapabilities(t *testing.T) {
	fix := newTestFixture(t)
	d, err := spawnContainedDaemon(spawnConfig{
		Bin:          fix.fakeDBBin,
		Args:         []string{"__sleeper"},
		ErrorLogPath: filepath.Join(t.TempDir(), "logs", "error.log"),
		ExtraEnv:     []string{helperEnvVar + "=1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()

	if got := noNewPrivs(t, d.PID()); got != "1" {
		t.Errorf("NoNewPrivs of the server = %s, want 1", got)
	}
	// The commands of "run" and "exec" are not restricted.
	cmd := exec.Command(fix.fakeDBBin, "__sleeper")
	cmd.Env = append(os.Environ(), helperEnvVar+"=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if got := noNewPrivs(t, cmd.Process.Pid); got != "0" {
		t.Errorf("NoNewPrivs of another child = %s, want 0", got)
	}
}
