package cli_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// A dump can put any text into an error message of the server. It must not steer
// the terminal.
func TestCLI_NoControlCharactersFromTheServer(t *testing.T) {
	h := newCLIHarness(t)
	if code, _, stderr := h.run(context.Background(), "up", "--name", "shop"); code != sandbox.ExitOK {
		t.Fatalf("up failed: exit=%d stderr=%s", code, stderr)
	}
	detail, err := h.mgr.Inspect(context.Background(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	const text = "first Ω\r\n\ttwo \x1b[2J\x1b]0;title\x07\x7f end\n"
	if err := os.WriteFile(h.layout.LoadLogPath(detail.Instance.ID), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := h.run(context.Background(), "logs", "shop", "--load")
	if want := "first Ω\r\n\ttwo ?[2J?]0;title?? end\n"; code != 0 || stdout != want {
		t.Errorf("logs: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	h.loadGate = func(context.Context, string, sandbox.GateOptions) (sandbox.GateResult, error) {
		return sandbox.GateResult{}, sandbox.NewExitErrorWithHint(sandbox.ExitRefusal, "bad\x1b[2J", "try\x07", nil)
	}
	h.rebuildManager()
	dump := filepath.Join(t.TempDir(), "x.sql")
	if err := os.WriteFile(dump, []byte("SELECT 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, stderr = h.run(context.Background(), "up", "--name", "other", "--from", dump)
	if want := "dbbox: bad?[2J\nhint: try?\n"; stderr != want {
		t.Errorf("error message %q, want %q", stderr, want)
	}
}
