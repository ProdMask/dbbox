package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/cli"
	"github.com/ProdMask/dbbox/internal/sandbox/manager"
)

func TestCLI_ListTellsAnUnfinishedLoad(t *testing.T) {
	h := newCLIHarness(t)
	ctx := context.Background()
	half := stoppedSandbox(t, h, "half", time.Hour)
	stoppedSandbox(t, h, "whole", time.Hour)
	half.LoadState = sandbox.LoadStateLoading
	if err := sandbox.WriteInstance(h.layout.InstanceJSONPath(half.ID), half); err != nil {
		t.Fatal(err)
	}

	_, stdout, _ := h.run(ctx, "ls")
	if !strings.Contains(lineWith(stdout, "half"), "stopped (load not finished)") || strings.Contains(lineWith(stdout, "whole"), "load") {
		t.Errorf("ls:\n%s", stdout)
	}
	_, stdout, _ = h.run(ctx, "ls", "--json")
	var list struct {
		Instances []struct {
			Name      string  `json:"name"`
			State     string  `json:"state"`
			LoadState *string `json:"load_state"`
		} `json:"sandboxes"`
	}
	if err := json.Unmarshal([]byte(stdout), &list); err != nil || len(list.Instances) != 2 {
		t.Fatalf("ls --json = %s, %v", stdout, err)
	}
	if got := list.Instances[0]; got.State != "stopped" || got.LoadState == nil || *got.LoadState != "loading" {
		t.Errorf("ls --json: %+v", got)
	}
	if got := list.Instances[1]; got.LoadState != nil {
		t.Errorf("ls --json: load_state = %q for a complete sandbox", *got.LoadState)
	}

	if _, stdout, _ = h.run(ctx, "inspect", "half"); !strings.Contains(stdout, "load not finished") {
		t.Errorf("inspect:\n%s", stdout)
	}
	if _, stdout, _ = h.run(ctx, "inspect", "half", "--json"); !strings.Contains(stdout, `"load_state": "loading"`) {
		t.Errorf("inspect --json:\n%s", stdout)
	}
	if code, _, stderr := h.run(ctx, "up", "--name", "half"); code != sandbox.ExitRuntime || !strings.Contains(stderr, "--recreate") {
		t.Errorf("up: exit=%d stderr=%s", code, stderr)
	}
}

func TestCLI_ListTellsThatAServerIsShuttingDown(t *testing.T) {
	h := newCLIHarness(t)
	inst := stoppedSandbox(t, h, "shop", time.Hour)
	now := time.Now()
	h.sup.states[inst.ID] = sandbox.RuntimeState{State: sandbox.StateRunning, Port: 23101, StopRequestedAt: &now}
	if _, stdout, _ := h.run(context.Background(), "ls"); !strings.Contains(lineWith(stdout, "shop"), "running (shutting down)") {
		t.Errorf("ls:\n%s", stdout)
	}
	if _, stdout, _ := h.run(context.Background(), "ls", "--json"); !strings.Contains(stdout, `"state": "running"`) {
		t.Errorf("ls --json:\n%s", stdout)
	}
}

// The exit code stays that of the command. The status file tells about the server.
func TestCLI_RunTellsThatTheServerHasDied(t *testing.T) {
	h := newCLIHarness(t)
	h.sup.ephemeralErr = sandbox.NewExitError(sandbox.ExitRuntime, "the database server has ended unexpectedly (exit code 137)", nil)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(testHelperEnv, "exec-child")
	status := filepath.Join(t.TempDir(), "status.json")
	code, _, stderr := h.run(context.Background(), "run", "--sandbox-status-file", status, "--", self, "0")
	if code != 0 || !strings.Contains(stderr, "ended unexpectedly (exit code 137)") || strings.Contains(stderr, "teardown") {
		t.Errorf("run: exit=%d stderr=%s", code, stderr)
	}
	if raw, err := os.ReadFile(status); err != nil || !strings.Contains(string(raw), `"sandbox_exit":1,"cmd_started":true,"cmd_exit":0`) {
		t.Errorf("status file = %s, %v", raw, err)
	}
}

// "dbbox logs shop | head -1": the reader has seen enough.
func TestCLI_LogsEndQuietlyWithTheirReader(t *testing.T) {
	h := newCLIHarness(t)
	inst := stoppedSandbox(t, h, "shop", time.Hour)
	if err := os.WriteFile(h.layout.ErrorLogPath(inst.ID), []byte("line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"logs", "shop"}, {"logs", "shop", "--follow", "--tail", "1"}} {
		var stderr bytes.Buffer
		code := cli.Run(context.Background(), args, cli.Config{
			ManagerFactory: func(sandbox.Options) (*manager.Manager, error) { return h.mgr, nil },
			Stdout:         writerFunc(func([]byte) (int, error) { return 0, syscall.EPIPE }),
			Stderr:         &stderr,
		})
		if code != sandbox.ExitOK || stderr.Len() != 0 {
			t.Errorf("%v: exit=%d stderr=%s", args, code, stderr.String())
		}
	}
}
