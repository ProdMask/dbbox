package cli

import (
	"fmt"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// startOnTerminal starts the parent as the foreground job of a new terminal and
// returns the keyboard.
func (c *childTest) startOnTerminal() *os.File {
	c.t.Helper()
	keyboard, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		c.t.Skip("no pseudo terminals here:", err)
	}
	c.t.Cleanup(func() { _ = keyboard.Close() })
	conn, err := keyboard.SyscallConn()
	if err != nil {
		c.t.Fatal(err)
	}
	var n int
	_ = conn.Control(func(fd uintptr) {
		if err = unix.IoctlSetPointerInt(int(fd), unix.TIOCSPTLCK, 0); err == nil {
			n, err = unix.IoctlGetInt(int(fd), unix.TIOCGPTN)
		}
	})
	if err != nil {
		c.t.Fatal(err)
	}
	screen, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		c.t.Fatal(err)
	}
	if c.cmd.Stdin == nil {
		c.cmd.Stdin = screen
	}
	c.cmd.Stdout, c.cmd.Stderr = screen, screen
	c.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 1}
	if err := c.cmd.Start(); err != nil {
		c.t.Fatal(err)
	}
	_ = screen.Close()
	c.t.Cleanup(func() {
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
	})
	c.read(keyboard)
	return keyboard
}

func TestRunChild_TerminalSendsCtrlCToTheCommandItself(t *testing.T) {
	t.Run("clean-up", func(t *testing.T) {
		c := newChildTest(t, "cleans", "")
		keyboard := c.startOnTerminal()
		c.expect("ready")
		_, _ = keyboard.WriteString("\x03")
		// The terminal shows the key. The signal must not come a second time from us.
		c.expect("^Cgot interrupt", "cleaned", "ended true 7 <nil>")
	})
	t.Run("many keys", func(t *testing.T) {
		c := newChildTest(t, "ignores", "short")
		keyboard := c.startOnTerminal()
		c.expect("ready")
		for i := 0; i < 3; i++ {
			_, _ = keyboard.WriteString("\x03")
			c.expect("^Cgot interrupt")
			c.expectSilence(1100 * time.Millisecond)
		}
		// Ctrl+\ is the way to end such a command. Go programs exit with 2 then.
		_, _ = keyboard.WriteString("\x1c")
		c.expect("^\\ended true 2 <nil>")

	})
	t.Run("stdin from a file", func(t *testing.T) {
		c := newChildTest(t, "cleans", "")
		null, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = null.Close() }()
		c.cmd.Stdin = null
		keyboard := c.startOnTerminal()
		c.expect("ready")
		_, _ = keyboard.WriteString("\x03")
		c.expect("^Cgot interrupt", "cleaned", "ended true 7 <nil>")
	})
	t.Run("signal to dbbox alone", func(t *testing.T) {
		c := newChildTest(t, "cleans", "")
		c.startOnTerminal()
		c.expect("ready")
		c.signal(syscall.SIGTERM)
		c.expect("got terminated", "cleaned", "ended true 7 <nil>")
	})
	t.Run("closed terminal", func(t *testing.T) {
		c := newChildTest(t, "plain", "")
		keyboard := c.startOnTerminal()
		c.expect("ready")
		_ = keyboard.Close()
		done := make(chan struct{})
		go func() { _ = c.cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(8 * time.Second):
			t.Fatal("dbbox stayed after its terminal was closed")
		}
	})
}

// A script in a terminal starts "dbbox run ... &" and later kills it.
func TestRunChild_SignalInATerminalScriptReachesWhatTheCommandStarted(t *testing.T) {
	c := newChildTest(t, "shell", "")
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	c.cmd.Stdin = null
	c.startOnTerminal()
	c.expect("ready")
	c.signal(syscall.SIGTERM)
	c.expectTogether("got terminated", "ended true 143 <nil>")
	c.expect("cleaned")
}
