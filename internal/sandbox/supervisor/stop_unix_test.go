//go:build unix

package supervisor

import (
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// A supervisor that hangs does not answer. The server itself is asked then.
func TestStopWithAHangingSupervisor(t *testing.T) {
	fix := newTestFixture(t)
	mgr, inst, rt := startSandbox(t, fix, nil)
	if err := syscall.Kill(rt.SupervisorPID, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	wake := func() { _ = syscall.Kill(rt.SupervisorPID, syscall.SIGCONT) }
	defer wake()
	if !waitUntil(10*time.Second, func() bool { // until then it still answers
		state, _ := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(rt.SupervisorPID)).Output()
		return strings.HasPrefix(strings.TrimSpace(string(state)), "T")
	}) {
		t.Fatal("the supervisor goes on")
	}

	if took, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Timeout: 30 * time.Second}); err != nil || took > 15*time.Second {
		t.Errorf("Stop = %v after %s", err, took)
	}
	if !shutDownCleanly(fix, inst) {
		t.Error("the server was killed")
	}
	wantState(t, mgr, inst, sandbox.StateStopped)
	wake()
	waitGone(t, rt, 5*time.Second)
	wantState(t, mgr, inst, sandbox.StateStopped)
}
