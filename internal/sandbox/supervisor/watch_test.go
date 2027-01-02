package supervisor

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// notes collects what is written to it, from any goroutine.
type notes struct {
	mu   sync.Mutex
	text strings.Builder
}

func (n *notes) Write(p []byte) (int, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.text.Write(p)
}

func (n *notes) String() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.text.String()
}

// The tests of the user fail because the server has died. They can't say so, and the
// log is deleted at the end.
func TestRunReportsThatItsServerHasDied(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "eph", func(i *sandbox.Instance) { i.Ephemeral = true })
	progress := &notes{}
	mgr := fix.newManager("DBBOX_TEST_CRASH_AFTER_MS=3000")
	mgr.Progress = progress
	mgr.Hooks.(*fakeDBHooks).crashAfterMS = 3000 // without a second process

	childFailed := errors.New("connection refused")
	reported := false
	err := mgr.RunEphemeral(context.Background(), inst, func(sandbox.RuntimeState) error {
		reported = waitUntil(30*time.Second, func() bool { return strings.Contains(progress.String(), "simulated fatal InnoDB crash") })
		return childFailed
	})
	if !reported {
		t.Errorf("nothing was reported while the command was running: %q", progress.String())
	}
	if err == nil || !strings.Contains(err.Error(), "server has ended unexpectedly") || !errors.Is(err, childFailed) {
		t.Errorf("RunEphemeral = %v", err)
	}
	if _, err := os.Stat(fix.layout.InstanceDir(inst.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the data folder is still there: %v", err)
	}
}

func TestRunIsQuietAboutANormalEnd(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "eph", func(i *sandbox.Instance) { i.Ephemeral = true })
	progress := &notes{}
	mgr := fix.newManager()
	mgr.Progress = progress
	if err := mgr.RunEphemeral(context.Background(), inst, func(sandbox.RuntimeState) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if progress.String() != "" {
		t.Errorf("reported %q", progress.String())
	}
}

// On macOS a second process owns the server of "run". When the server dies it must
// not delete the folder while the command still runs and the log is still needed.
func TestWatchdogKeepsTheFolderUntilItsParentHasFinished(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "eph", func(i *sandbox.Instance) { i.Ephemeral = true })
	mgr := fix.newManager()
	mgr.Hooks.(*fakeDBHooks).crashAfterMS = 1500
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- mgr.runWatchdogLoopIO(context.Background(), inst.ID, 0, stdinR, stdoutW) }()
	frame, err := io.ReadAll(stdoutR)
	if err != nil || !strings.Contains(string(frame), `"ok":true`) {
		t.Fatalf("no start: %s, %v", frame, err)
	}

	select {
	case err := <-done:
		t.Errorf("the watchdog has left its parent alone: %v", err)
	case <-time.After(4 * time.Second):
	}
	if _, err := os.Stat(fix.layout.ErrorLogPath(inst.ID)); err != nil {
		t.Errorf("the log is gone: %v", err)
	}
	_ = stdinW.Close()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the watchdog does not end")
	}
	if _, err := os.Stat(fix.layout.InstanceDir(inst.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the data folder is still there: %v", err)
	}
}

// t.Fatal and a panic inside the function of the caller end it like this. The server
// is killed then and has not died by itself.
func TestRunWithAFunctionThatDoesNotReturn(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "eph", func(i *sandbox.Instance) { i.Ephemeral = true })
	progress := &notes{}
	mgr := fix.newManager()
	mgr.Progress = progress
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = mgr.RunEphemeral(context.Background(), inst, func(sandbox.RuntimeState) error {
			runtime.Goexit()
			return nil
		})
		t.Error("RunEphemeral has returned")
	}()
	<-done
	time.Sleep(200 * time.Millisecond)
	if got := progress.String(); got != "" {
		t.Errorf("reported: %q", got)
	}
	if _, err := os.Stat(fix.layout.InstanceDir(inst.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the data folder is still there: %v", err)
	}
}
