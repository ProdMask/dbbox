package cli_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestCLI_GateFlagsExistOnlyWithAGate(t *testing.T) {
	gateFlags := []string{"--evidence", "--allow-unmasked", "--no-scan"}
	dump := filepath.Join(t.TempDir(), "x.sql")
	if err := os.WriteFile(dump, []byte("SELECT 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(testHelperEnv, "fake-sql-client")
	ctx := context.Background()

	t.Run("without", func(t *testing.T) {
		h := newCLIHarness(t)
		for _, f := range gateFlags {
			for _, args := range [][]string{{"up", "--from", dump, f}, {"run", "--from", dump, f, "--", selfExe}} {
				if code, _, stderr := h.run(ctx, args...); ownCode(code, stderr) != sandbox.ExitUsage || !strings.Contains(stderr, "unknown flag") {
					t.Errorf("%q: exit=%d stderr=%q, want an unknown flag", args, code, stderr)
				}
			}
		}
		var texts strings.Builder
		for _, args := range [][]string{
			{"up", "--help"}, {"run", "--help"},
			{"up", "--name", "shop", "--from", "-"},
			{"run", "--from", "-", "--", selfExe},
			{"ls"}, {"inspect", "shop"}, {"exec", "shop", "--", selfExe}, {"up", "--name", "shop"},
		} {
			code, stdout, stderr := h.runWithStdin(ctx, strings.NewReader("SELECT 1;\n"), args...)
			if code != 0 {
				t.Errorf("%q: exit=%d stderr=%s", args, code, stderr)
			}
			texts.WriteString(stdout + stderr)
		}
		if m := regexp.MustCompile(`(?i).*(evidence|provenance|\bscan|\bunmask|\bmasked|\bmasking).*`).FindString(texts.String()); m != "" {
			t.Errorf("nothing is checked without a gate, but the output says %q", m)
		}
	})

	t.Run("with", func(t *testing.T) {
		h := newCLIHarness(t)
		var (
			got    sandbox.GateOptions
			path   string
			refuse error
		)
		h.loadGate = func(_ context.Context, dumpPath string, opts sandbox.GateOptions) (sandbox.GateResult, error) {
			got, path = opts, dumpPath
			return sandbox.GateResult{Provenance: "masked"}, refuse
		}
		h.rebuildManager()
		_, help, _ := h.run(ctx, "up", "--help")
		for _, f := range gateFlags {
			if !strings.Contains(help, f) {
				t.Errorf("help lacks %s", f)
			}
		}
		if code, _, stderr := h.runWithStdin(ctx, strings.NewReader("SELECT 1;\n"), "up", "--name", "a", "--from", "-"); code != 0 || path != "-" {
			t.Errorf("--from -: exit=%d, the gate got the path %q, stderr=%q", code, path, stderr)
		}
		refuse = errors.New("not without a check")
		for _, args := range [][]string{{"--from", dump, "--no-scan"}, {"--from", "-", "--no-scan"}} {
			code, _, stderr := h.runWithStdin(ctx, strings.NewReader("SELECT 1;\n"), append([]string{"up", "--name", "c"}, args...)...)
			if code == 0 || !got.NoScan || !strings.Contains(stderr, "not without a check") {
				t.Errorf("%q: exit=%d, the gate got %+v, stderr=%q", args, code, got, stderr)
			}
		}
		refuse = nil
		code, stdout, stderr := h.run(ctx, "up", "--name", "b", "--from", dump, "--evidence", "e.json", "--allow-unmasked")
		if code != 0 || !strings.Contains(stdout, "masked") {
			t.Errorf("exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if got.EvidencePath != "e.json" || !got.AllowUnmasked {
			t.Errorf("the gate got %+v", got)
		}
		if _, ls, _ := h.run(ctx, "ls"); !strings.Contains(ls, "PROVENANCE") || !strings.Contains(ls, "masked") {
			t.Errorf("ls: %q", ls)
		}
	})
}
