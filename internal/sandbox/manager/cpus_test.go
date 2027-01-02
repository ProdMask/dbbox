package manager

import (
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestCheckCPUs(t *testing.T) {
	for _, tc := range []struct {
		goos string
		cpus int
		want int
	}{
		{"linux", 2, sandbox.ExitOK},
		{"windows", 2, sandbox.ExitOK},
		{"darwin", 0, sandbox.ExitOK},
		{"darwin", 2, sandbox.ExitUsage},
		{"linux", -1, sandbox.ExitUsage},
	} {
		if err := checkCPUsForOS(tc.cpus, tc.goos); sandbox.ExitCode(err) != tc.want {
			t.Errorf("--cpus %d on %s: %v", tc.cpus, tc.goos, err)
		}
	}
}
