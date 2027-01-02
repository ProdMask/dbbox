package cli_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// A script that runs `dbbox down "$NAME" --rm` with NAME unset must not delete
// the sandbox that belongs to the current folder.
func TestCLI_EmptyNameIsRefused(t *testing.T) {
	h := newCLIHarness(t)
	if code, _, stderr := h.run(context.Background(), "up"); code != sandbox.ExitOK {
		t.Fatalf("up: exit %d, %s", code, stderr)
	}
	for _, args := range [][]string{{"down", "", "--rm"}, {"down", " "}, {"rm", ""}, {"inspect", ""}, {"up", "--name", ""}} {
		if code, _, stderr := h.run(context.Background(), args...); code != sandbox.ExitUsage || !strings.Contains(stderr, "empty") {
			t.Errorf("%q: exit %d, %s", args, code, stderr)
		}
	}
	if code, out, _ := h.run(context.Background(), "ls"); code != sandbox.ExitOK || !strings.Contains(out, "running") {
		t.Errorf("the sandbox is gone:\n%s", out)
	}
}
