package cli_test

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// stoppedSandbox creates a stopped sandbox that was last used age ago.
func stoppedSandbox(t *testing.T, h *cliHarness, name string, age time.Duration) sandbox.Instance {
	t.Helper()
	for _, args := range [][]string{{"up", "--name", name}, {"down", name}} {
		if code, _, stderr := h.run(context.Background(), args...); code != sandbox.ExitOK {
			t.Fatalf("%v: exit=%d stderr=%s", args, code, stderr)
		}
	}
	reg, err := sandbox.ReadNamesRegistry(h.layout.NamesPath())
	if err != nil {
		t.Fatal(err)
	}
	path := h.layout.InstanceJSONPath(reg.Names[name])
	inst, err := sandbox.ReadInstance(path)
	if err != nil {
		t.Fatal(err)
	}
	inst.CreatedAt, inst.UpdatedAt = h.fakeNow.Add(-age), h.fakeNow.Add(-age)
	if err := sandbox.WriteInstance(path, inst); err != nil {
		t.Fatal(err)
	}
	h.sup.states = map[string]sandbox.RuntimeState{}
	return inst
}

func TestCLI_PruneRemovesNamedSandboxesOnlyWhenAsked(t *testing.T) {
	h := newCLIHarness(t)
	ctx := context.Background()
	inst := stoppedSandbox(t, h, "shop", 30*24*time.Hour)
	exists := func() bool {
		_, err := os.Stat(h.layout.InstanceJSONPath(inst.ID))
		return err == nil
	}

	if code, _, stderr := h.run(ctx, "prune"); code != sandbox.ExitOK || !exists() {
		t.Fatalf("plain prune: exit=%d, sandbox exists=%v, stderr=%s", code, exists(), stderr)
	}
	for _, age := range []string{"0s", "0d", "0", ""} {
		if code, _, _ := h.run(ctx, "prune", "--older-than", age); code != sandbox.ExitUsage {
			t.Errorf("--older-than %q: exit=%d, want %d", age, code, sandbox.ExitUsage)
		}
	}

	code, planned, stderr := h.run(ctx, "prune", "--older-than", "7d", "--dry-run")
	if code != sandbox.ExitOK || !exists() {
		t.Fatalf("dry run: exit=%d, sandbox exists=%v, stderr=%s", code, exists(), stderr)
	}
	line := lineWith(planned, "shop")
	for _, want := range []string{"remove", "30d", "KB", "not used"} {
		if !strings.Contains(line, want) {
			t.Errorf("dry run line %q lacks %q", line, want)
		}
	}
	code, done, stderr := h.run(ctx, "prune", "--older-than", "7d")
	if code != sandbox.ExitOK || exists() {
		t.Fatalf("prune: exit=%d, sandbox exists=%v, stderr=%s", code, exists(), stderr)
	}
	if got := lineWith(done, "shop"); got != line {
		t.Errorf("real run says %q, dry run said %q", got, line)
	}
}

func TestCLI_PruneFailureStillPrintsTheRest(t *testing.T) {
	h := newCLIHarness(t)
	// The lock of this folder can't be opened.
	for _, dir := range []string{h.layout.InstanceDir("aaaa2222"), h.layout.InstanceLockPath("aaaa2222"), h.layout.InstanceDir("bbbb2222")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	code, stdout, stderr := h.run(context.Background(), "prune", "--json")
	if code != sandbox.ExitRuntime || stderr == "" {
		t.Errorf("exit=%d stderr=%q, want exit 1 and a message", code, stderr)
	}
	var out struct {
		Items []struct {
			Action string `json:"action"`
			Name   string `json:"name"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("%v in %s", err, stdout)
	}
	if len(out.Items) != 2 || out.Items[0].Action != "failed" || out.Items[1].Action != "remove" || out.Items[1].Name != "bbbb2222" {
		t.Errorf("items = %+v", out.Items)
	}
}

func TestCLI_ListMarksADamagedSandbox(t *testing.T) {
	h := newCLIHarness(t)
	ctx := context.Background()
	bad := stoppedSandbox(t, h, "bad", time.Hour)
	stoppedSandbox(t, h, "good", time.Hour)
	if err := os.WriteFile(h.layout.InstanceJSONPath(bad.ID), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := h.run(ctx, "ls")
	if code != sandbox.ExitOK {
		t.Fatalf("ls: exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(lineWith(stdout, "bad"), "unreadable") || strings.Contains(lineWith(stdout, "good"), "unreadable") {
		t.Errorf("ls does not mark the damaged sandbox:\n%s", stdout)
	}
	if !strings.Contains(stderr, "bad") || !strings.Contains(stderr, "rm bad --force") {
		t.Errorf("ls does not say what is wrong: %q", stderr)
	}

	code, stdout, stderr = h.run(ctx, "ls", "--json")
	var out struct {
		Instances []struct {
			Name    string `json:"name"`
			State   string `json:"state"`
			Problem string `json:"problem"`
		} `json:"sandboxes"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); code != sandbox.ExitOK || err != nil {
		t.Fatalf("ls --json: exit=%d err=%v stderr=%s", code, err, stderr)
	}
	if len(out.Instances) != 2 || out.Instances[0].Problem == "" || out.Instances[0].State != "stopped" || out.Instances[1].Problem != "" {
		t.Errorf("ls --json = %+v", out.Instances)
	}

	if code, _, stderr := h.run(ctx, "rm", "bad", "--force"); code != sandbox.ExitOK {
		t.Errorf("rm --force: exit=%d stderr=%s", code, stderr)
	}
}

// lineWith returns the first line of text that has word as a field.
func lineWith(text, word string) string {
	for _, line := range strings.Split(text, "\n") {
		for _, field := range strings.Fields(line) {
			if field == word {
				return line
			}
		}
	}
	return ""
}
