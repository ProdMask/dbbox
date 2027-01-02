package manager

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
	"github.com/ProdMask/dbbox/internal/sandbox/supervisor"
)

const (
	embedderEnv     = "DBBOX_TEST_EMBEDDER" // what the program does first
	embedderRootEnv = "DBBOX_TEST_EMBEDDER_ROOT"
)

// embedderMain is a program of somebody who uses this package. It starts a
// sandbox in main. With a fault in the guard it would start itself for ever, so
// each copy counts itself in a file and the third one does nothing.
func embedderMain() {
	first := os.Getenv(embedderEnv)
	if first == "" {
		return
	}
	root := os.Getenv(embedderRootEnv)
	started := filepath.Join(root, "started")
	f, err := os.OpenFile(started, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		os.Exit(1)
	}
	_, _ = f.WriteString("x")
	_ = f.Close()
	if b, err := os.ReadFile(started); err != nil || len(b) > 2 {
		os.Exit(1)
	}

	switch first {
	case "supervise":
		RunIfSupervisor()
	case "print":
		fmt.Println("welcome to my program")
	}

	mgr, err := New(sandbox.Options{
		StateDir:   filepath.Join(root, "my state"),
		CacheDir:   filepath.Join(root, "my cache"),
		RuntimeDir: filepath.Join(root, "rt"),
	})
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	tpl := filepath.Join(root, "tpl")
	_ = os.MkdirAll(tpl, 0o700)
	mgr.EngineManager = &fakeEngineMgr{baseDir: filepath.Join(root, "no engine")}
	mgr.EnsureTemplate = func(context.Context, sandbox.Layout, engine.Driver, string, sandbox.EngineSpec, engine.TemplateConfig) (string, error) {
		return tpl, nil
	}
	opts := UpOptions{Name: "shop", BootTimeout: "10s", EngineDir: filepath.Join(root, "no engine")}
	if first == "ephemeral" {
		err = mgr.RunEphemeral(context.Background(), RunOptions{UpOptions: opts}, nil)
	} else {
		_, err = mgr.Up(context.Background(), opts)
	}
	fmt.Println("up:", err)
	if first == "stays" {
		time.Sleep(20 * time.Second)
	}
	os.Exit(0)
}

func runEmbedder(t *testing.T, first string, env ...string) (output string, started int) {
	t.Helper()
	root := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0])
	cmd.Env = append(append(os.Environ(), embedderEnv+"="+first, embedderRootEnv+"="+root), env...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	b, err := os.ReadFile(filepath.Join(root, "started"))
	if err != nil {
		t.Fatal(err)
	}
	return string(out), len(b)
}

func TestProgramThatIgnoresTheHiddenCommandStopsAfterOneCopy(t *testing.T) {
	for _, first := range []string{"nothing", "print"} {
		out, started := runEmbedder(t, first)
		if started != 2 {
			t.Errorf("%s: %d processes, want the program and one copy", first, started)
		}
		if !strings.Contains(out, "dbbox.RunIfSupervisor()") {
			t.Errorf("%s: the error does not name the missing call: %s", first, out)
		}
	}
}

func TestSupervisorCopyRefusesToStartSandboxes(t *testing.T) {
	for _, first := range []string{"nothing", "ephemeral"} {
		out, started := runEmbedder(t, first, supervisor.ChildEnv+"=abcd2345")
		if started != 1 || !strings.Contains(out, "started to supervise sandbox abcd2345") {
			t.Errorf("%s: %d processes: %s", first, started, out)
		}
	}
}

// The copy finds the sandbox in folders that only the options of the program
// name. It then fails because there is no server program.
func TestRunIfSupervisorUsesTheFoldersOfTheProgram(t *testing.T) {
	out, started := runEmbedder(t, "supervise")
	if started != 2 || strings.Contains(out, "must call manager.") || !strings.Contains(out, "no engine") {
		t.Fatalf("%d processes: %s", started, out)
	}
}

func TestRunIfSupervisorReturnsInOtherProcesses(t *testing.T) {
	RunIfSupervisor()
	t.Setenv(supervisor.ChildEnv, "abcd2345")
	RunIfSupervisor() // Set, but without the hidden command.
}
