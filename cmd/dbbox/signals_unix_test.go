//go:build unix

package main

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

const (
	helperEnv = "DBBOX_TEST_END_SIGNALS"
	exitEnded = 42
)

// TestHelperEndSignals is no test. It stands for a command that cleans up at its end.
func TestHelperEndSignals(t *testing.T) {
	if os.Getenv(helperEnv) == "" {
		t.Skip("only used by the other tests")
	}
	ctx, stop := signalContext()
	defer stop()
	_, _ = os.Stderr.WriteString("ready\n")
	in := bufio.NewReader(os.Stdin)
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			break
		}
		switch line {
		case "write\n":
			_, _ = os.Stdout.WriteString("x\n")
		case "other pipe\n":
			r, w, err := os.Pipe()
			if err != nil {
				os.Exit(1)
			}
			_ = r.Close()
			if _, err := w.WriteString("x\n"); !errors.Is(err, syscall.EPIPE) {
				os.Exit(1)
			}
			_ = w.Close()
		}
		_, _ = os.Stderr.WriteString("done\n")
	}
	select {
	case <-ctx.Done():
		time.Sleep(500 * time.Millisecond) // stops its server, deletes its files
		os.Exit(exitEnded)
	case <-time.After(20 * time.Second):
		os.Exit(1)
	}
}

type helper struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr *bufio.Reader
}

func startHelper(t *testing.T, shell string) *helper {
	t.Helper()
	cmd := exec.Command("sh", "-c", shell+` exec "$0" -test.run='^TestHelperEndSignals$'`, os.Args[0])
	cmd.Env = append(os.Environ(), helperEnv+"=1")
	h := &helper{cmd: cmd}
	var err error
	if h.stdin, err = cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if h.stdout, err = cmd.StdoutPipe(); err != nil {
		t.Fatal(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	h.stderr = bufio.NewReader(stderr)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	h.answer(t)
	return h
}

func (h *helper) answer(t *testing.T) {
	t.Helper()
	if _, err := h.stderr.ReadString('\n'); err != nil {
		t.Fatalf("the helper has ended: %v, %v", err, h.cmd.Wait())
	}
}

func (h *helper) tell(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(h.stdin, line+"\n"); err != nil {
		t.Fatal(err)
	}
	h.answer(t)
}

// ended reports whether the helper ends by itself, after a clean up.
func (h *helper) ended(t *testing.T, limit time.Duration) bool {
	t.Helper()
	_ = h.stdin.Close()
	done := make(chan error, 1)
	go func() { done <- h.cmd.Wait() }()
	select {
	case <-done:
		if h.cmd.ProcessState.ExitCode() != exitEnded {
			t.Errorf("the helper was %s, it could not clean up", h.cmd.ProcessState)
		}
		return true
	case <-time.After(limit):
		return false
	}
}

func TestClosedTerminalEndsTheCommand(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT} {
		h := startHelper(t, "")
		if err := h.cmd.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
		if !h.ended(t, 15*time.Second) {
			t.Errorf("%s was ignored", sig)
		}
	}
}

// A closed terminal sends SIGHUP from the kernel and from the shell, "timeout" sends
// SIGTERM to dbbox and to its process group.
func TestRepeatedSignalDoesNotStopTheCleanUp(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGTERM} {
		h := startHelper(t, "")
		for range 3 {
			_ = h.cmd.Process.Signal(sig)
			time.Sleep(50 * time.Millisecond)
		}
		if !h.ended(t, 15*time.Second) {
			t.Errorf("%s was ignored", sig)
		}
	}
}

func TestNohupIsRespected(t *testing.T) {
	h := startHelper(t, `trap "" HUP;`)
	if err := h.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if h.ended(t, 2500*time.Millisecond) {
		t.Error("SIGHUP has ended the command although it was started to ignore it")
	}
}

// "dbbox run ... | head": the reader of stdout has gone.
func TestBrokenStdoutEndsTheCommand(t *testing.T) {
	h := startHelper(t, "")
	_ = h.stdout.Close()
	h.tell(t, "write")
	if !h.ended(t, 15*time.Second) {
		t.Error("the command goes on")
	}
}

// Any other broken pipe is an error of its own, like that of a client that has
// ended with an SQL error.
func TestOtherBrokenPipeIsNoReasonToEnd(t *testing.T) {
	h := startHelper(t, "")
	h.tell(t, "other pipe")
	if h.ended(t, 2500*time.Millisecond) {
		t.Error("the command was cancelled")
	}
}
