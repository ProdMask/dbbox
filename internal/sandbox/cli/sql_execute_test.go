package cli_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestCLI_SQLExecuteFlag(t *testing.T) {
	h := newCLIHarness(t)
	if code, _, stderr := h.run(context.Background(), "up", "--name", "shop"); code != sandbox.ExitOK {
		t.Fatalf("up failed: exit=%d stderr=%s", code, stderr)
	}
	t.Setenv(testHelperEnv, "fake-sql-client")
	const query = "-- note\nSELECT 1;"
	for _, args := range [][]string{
		{"sql", "shop", "-e", query},
		{"sql", "-e", query, "shop"},
		{"sql", "shop", "--execute=" + query},
		{"sql", "shop", "-e", query, "--", "--table"},
	} {
		code, stdout, stderr := h.run(context.Background(), args...)
		if code != 0 {
			t.Errorf("%q: exit=%d stderr=%s", args, code, stderr)
			continue
		}
		var report struct {
			Args []string `json:"args"`
		}
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("decode fake client output: %v\nraw=%s", err, stdout)
		}
		if !slices.Contains(report.Args, "--execute="+query) {
			t.Errorf("%q: client args %q lack the query", args, report.Args)
		}
		if slices.Contains(args, "--table") && !slices.Contains(report.Args, "--table") {
			t.Errorf("%q: client args %q lack --table", args, report.Args)
		}
	}
	for _, args := range [][]string{
		{"sql", "shop", "-e", ""},
		{"sql", "shop", "-e", "SELECT 1", "--file", "x.sql"},
	} {
		if code, _, stderr := h.run(context.Background(), args...); ownCode(code, stderr) != sandbox.ExitUsage {
			t.Errorf("%q: exit=%d want %d", args, code, sandbox.ExitUsage)
		}
	}
}

func TestCLI_SQLBinaryMode(t *testing.T) {
	h := newCLIHarness(t)
	if code, _, stderr := h.run(context.Background(), "up", "--name", "shop"); code != sandbox.ExitOK {
		t.Fatalf("up failed: exit=%d stderr=%s", code, stderr)
	}
	file := filepath.Join(t.TempDir(), "x.sql")
	if err := os.WriteFile(file, []byte("SELECT 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(testHelperEnv, "fake-sql-client")
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{[]string{"sql", "shop", "--file", file}, true},
		{[]string{"sql", "shop"}, true},
		{[]string{"sql", "shop", "--", "--table"}, true},
		{[]string{"sql", "shop", "-e", `SELECT 1\G`}, false},
		{[]string{"sql", "shop", "--", "-e", `SELECT 1\G`}, false},
		{[]string{"sql", "shop", "--", "-NBe", `SELECT 1\G`}, false},
		{[]string{"sql", "shop", "--", `--execute=SELECT 1\G`}, false},
		{[]string{"sql", "shop", "--file", file, "--", "--skip-binary-mode"}, true},
	} {
		code, stdout, stderr := h.runWithStdin(context.Background(), strings.NewReader("SELECT 2;\n"), tc.args...)
		if code != 0 {
			t.Errorf("%q: exit=%d stderr=%s", tc.args, code, stderr)
			continue
		}
		var report struct {
			Args []string `json:"args"`
		}
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("decode fake client output: %v\nraw=%s", err, stdout)
		}
		on := slices.Index(report.Args, "--binary-mode")
		if (on >= 0) != tc.want {
			t.Errorf("%q: client args %q, --binary-mode wanted: %v", tc.args, report.Args, tc.want)
		}
		if off := slices.Index(report.Args, "--skip-binary-mode"); off >= 0 && off < on {
			t.Errorf("%q: --skip-binary-mode must come last to count: %q", tc.args, report.Args)
		}
	}
}

func TestCLI_LoadWarningsAreShown(t *testing.T) {
	h := newCLIHarness(t)
	empty := filepath.Join(t.TempDir(), "empty.sql")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(testHelperEnv, "fake-sql-client")
	for _, args := range [][]string{
		{"up", "--name", "shop", "--from", empty},
		{"run", "--from", empty, "--", selfExe},
	} {
		code, _, stderr := h.run(context.Background(), args...)
		if code != 0 || !strings.Contains(stderr, "warning: the dump contains no SQL statement") {
			t.Errorf("%q: exit=%d stderr=%q", args, code, stderr)
		}
	}
}

func TestCLI_SQLFileUnpacksGzip(t *testing.T) {
	h := newCLIHarness(t)
	if code, _, stderr := h.run(context.Background(), "up", "--name", "shop"); code != sandbox.ExitOK {
		t.Fatalf("up failed: exit=%d stderr=%s", code, stderr)
	}
	var packed bytes.Buffer
	w := gzip.NewWriter(&packed)
	_, _ = w.Write([]byte("SELECT 42;\n"))
	_ = w.Close()
	file := filepath.Join(t.TempDir(), "x.sql.gz")
	if err := os.WriteFile(file, packed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(testHelperEnv, "fake-sql-client")
	code, stdout, stderr := h.run(context.Background(), "sql", "shop", "--file", file)
	if code != 0 || !strings.Contains(stdout, `"stdin":"SELECT 42;\n"`) {
		t.Errorf("exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
}

func TestCLI_SQLFileFromStandardInput(t *testing.T) {
	h := newCLIHarness(t)
	if code, _, stderr := h.run(context.Background(), "up", "--name", "shop"); code != sandbox.ExitOK {
		t.Fatalf("up failed: exit=%d stderr=%s", code, stderr)
	}
	var packed bytes.Buffer
	w := gzip.NewWriter(&packed)
	_, _ = w.Write([]byte("SELECT 42;\n"))
	_ = w.Close()
	t.Setenv(testHelperEnv, "fake-sql-client")
	for name, input := range map[string]string{"plain": "SELECT 42;\n", "gzip": packed.String()} {
		code, stdout, stderr := h.runWithStdin(context.Background(), strings.NewReader(input), "sql", "shop", "--file", "-")
		if code != 0 || !strings.Contains(stdout, `"stdin":"SELECT 42;\n"`) || !strings.Contains(stdout, `"--binary-mode"`) {
			t.Errorf("%s: exit=%d stdout=%s stderr=%s", name, code, stdout, stderr)
		}
	}
	if code, _, stderr := h.runWithStdin(context.Background(), strings.NewReader("PK\x03\x04rest"), "sql", "shop", "--file", "-"); ownCode(code, stderr) != sandbox.ExitUsage {
		t.Errorf("a zip file: exit=%d stderr=%s", code, stderr)
	}
}
