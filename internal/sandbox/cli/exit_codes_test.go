package cli_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ownCode returns the code of dbbox itself, which run, exec and sql only tell in
// the message.
func ownCode(code int, stderr string) int {
	if _, after, found := strings.Cut(stderr, "(code "); found && code == 125 {
		fmt.Sscanf(after, "%d", &code)
	}
	return code
}

// run, exec and sql end with the code of the command. 125, 126 and 127 say that
// there is none, as with "docker run".
func TestExitCodesOfRunExecAndSQL(t *testing.T) {
	h := newCLIHarness(t)
	if code, _, stderr := h.run(context.Background(), "up", "--name", "shop"); code != 0 {
		t.Fatal(stderr)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(testHelperEnv, "exec-child")
	broken := filepath.Join(t.TempDir(), "broken.exe")
	if err := os.WriteFile(broken, []byte("no program"), 0o644); err != nil {
		t.Fatal(err)
	}
	status := filepath.Join(t.TempDir(), "status.json")

	for _, tc := range []struct {
		args   []string
		want   int
		stderr string // part of the message
		status string // part of the status file
	}{
		{args: []string{"exec", "shop", "--", self, "2"}, want: 2},
		{args: []string{"exec", "shop", "--", "no-such-command"}, want: 127, stderr: "no-such-command"},
		{args: []string{"exec", "shop", "--", filepath.Join(t.TempDir(), "nothing")}, want: 127, stderr: "nothing"},
		{args: []string{"exec", "shop", "--", broken}, want: 126, stderr: "broken.exe"},
		{args: []string{"exec", "nobody", "--", self}, want: 125, stderr: "(code 1)"},
		{args: []string{"exec", "shop"}, want: 125, stderr: "(code 2)"},
		{args: []string{"sql", "nobody"}, want: 125, stderr: "(code 1)"},
		{args: []string{"sql", "shop", "--file", "x.sql", "-e", "SELECT 1"}, want: 125, stderr: "(code 2)"},
		{args: []string{"sql", "shop", "--", "--host=db.example"}, want: 125, stderr: "(code 3)"},
		{args: []string{"run", "--", self, "2"}, want: 2, status: `"sandbox_exit":0,"cmd_started":true,"cmd_exit":2`},
		{args: []string{"run", "--", "no-such-command"}, want: 127, stderr: "no-such-command", status: `"sandbox_exit":0,"cmd_started":false,"cmd_exit":127`},
		{args: []string{"run", "--", broken}, want: 126, stderr: "broken.exe", status: `"cmd_exit":126`},
		{args: []string{"run", "--no-such-flag", "--", self}, want: 125, stderr: "(code 2)"},
		{args: []string{"run", "--from", "nothing.sql", "--", self}, want: 125, stderr: "(code ", status: `"cmd_started":false,"cmd_exit":0`},
	} {
		args := tc.args
		if args[0] == "run" {
			args = append([]string{"run", "--sandbox-status-file", status}, args[1:]...)
		}
		code, _, stderr := h.run(context.Background(), args...)
		if code != tc.want || !strings.Contains(stderr, tc.stderr) {
			t.Errorf("%q: exit %d, want %d and %q in: %s", tc.args, code, tc.want, tc.stderr, stderr)
		}
		if raw, _ := os.ReadFile(status); !strings.Contains(string(raw), tc.status) {
			t.Errorf("%q: status file %s, want %s", tc.args, raw, tc.status)
		}
	}
}
