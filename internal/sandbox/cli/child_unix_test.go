//go:build unix

package cli

import (
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

func prepareChildTest() {}

// startWithoutTerminal starts the parent like CI does.
func (c *childTest) startWithoutTerminal() {
	c.t.Helper()
	c.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	c.start()
}

func (c *childTest) signal(sig syscall.Signal) {
	c.t.Helper()
	if err := c.cmd.Process.Signal(sig); err != nil {
		c.t.Fatal(err)
	}
}

func TestRunChild_PassesSignalsOnAndWaits(t *testing.T) {
	for _, tc := range []struct {
		sig  syscall.Signal
		name string
		code string
	}{
		{syscall.SIGINT, "interrupt", "130"},
		{syscall.SIGTERM, "terminated", "143"},
		{syscall.SIGHUP, "hangup", "129"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newChildTest(t, "cleans", "")
			c.startWithoutTerminal()
			c.expect("ready")
			c.signal(tc.sig)
			c.expect("got "+tc.name, "cleaned", "ended true 7 <nil>")

			c = newChildTest(t, "plain", "")
			c.startWithoutTerminal()
			c.expect("ready")
			c.signal(tc.sig)
			c.expect("ended true " + tc.code + " <nil>")
		})
	}
}

func TestRunChild_SignalReachesWhatTheCommandStarted(t *testing.T) {
	c := newChildTest(t, "shell", "")
	c.startWithoutTerminal()
	c.expect("ready")
	c.signal(syscall.SIGTERM)
	c.expectTogether("got terminated", "ended true 143 <nil>")
	c.expect("cleaned")
}

func TestRunChild_KillsAfterTheDelay(t *testing.T) {
	c := newChildTest(t, "ignores", "short")
	c.startWithoutTerminal()
	c.expect("ready")
	c.signal(syscall.SIGTERM)
	c.expect("got terminated", "ended true 143 <nil>")
}

func TestRunChild_SecondSignalKills(t *testing.T) {
	c := newChildTest(t, "ignores", "")
	c.startWithoutTerminal()
	c.expect("ready")
	c.signal(syscall.SIGINT)
	c.expect("got interrupt")
	// "timeout" sends its signal twice at once. That is one request.
	c.signal(syscall.SIGINT)
	c.expectSilence(1200 * time.Millisecond)
	c.signal(syscall.SIGTERM)
	c.expect("ended true 130 <nil>")
}

func TestRunChild_InterruptNeverEndsAnInteractiveCommand(t *testing.T) {
	c := newChildTest(t, "ignores", "interactive short")
	c.startWithoutTerminal()
	c.expect("ready")
	for i := 0; i < 3; i++ {
		c.signal(syscall.SIGINT)
		c.expect("got interrupt")
		c.expectSilence(1100 * time.Millisecond)
	}
	c.signal(syscall.SIGTERM)
	c.expect("got terminated", "ended true 143 <nil>")
}

func TestRunChild_NohupStaysInForce(t *testing.T) {
	if signal.Ignored(syscall.SIGHUP) {
		t.Skip("this test run ignores SIGHUP itself")
	}
	c := newChildTest(t, "plain", "")
	path, args := c.cmd.Path, c.cmd.Args
	env := c.cmd.Env
	c.cmd = exec.Command("/bin/sh", append([]string{"-c", `trap "" HUP; exec "$0"`, path}, args[1:]...)...)
	c.cmd.Env = env
	c.startWithoutTerminal()
	c.expect("ready")
	c.signal(syscall.SIGHUP)
	c.expectSilence(500 * time.Millisecond)
	c.signal(syscall.SIGTERM)
	c.expect("ended true 143 <nil>")
}
