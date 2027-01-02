//go:build windows

package cli

import (
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// prepareChildTest makes this process react to Ctrl+C even when the test run was
// started without (the setting is inherited), and sends the keys as asked.
func prepareChildTest() {
	setHandler := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleCtrlHandler")
	_, _, _ = setHandler.Call(0, 0)
	if os.Getenv(childRoleEnv) != "parent" {
		go func() { // Don't outlive the test.
			_, _ = io.Copy(io.Discard, os.Stdin)
			os.Exit(1)
		}()
		return
	}
	keys := strings.Count(os.Getenv(childWaysEnv), "key")
	whenTold(func() {
		for range keys {
			// To all processes in this console, which is hidden and only ours.
			_ = windows.GenerateConsoleCtrlEvent(windows.CTRL_C_EVENT, 0)
			time.Sleep(1500 * time.Millisecond)
		}
	})
}

func (c *childTest) startInConsole() {
	c.t.Helper()
	c.cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	c.start()
}

func TestRunChild_CtrlCLetsTheCommandCleanUp(t *testing.T) {
	c := newChildTest(t, "cleans", "key")
	c.startInConsole()
	c.expect("ready")
	c.goOn()
	c.expect("got interrupt", "cleaned", "ended true 7 <nil>")

	c = newChildTest(t, "plain", "key")
	c.startInConsole()
	c.expect("ready")
	c.goOn()
	c.expect("ended true 130 <nil>")
}

func TestRunChild_SecondCtrlCKills(t *testing.T) {
	c := newChildTest(t, "ignores", "key key")
	c.startInConsole()
	c.expect("ready")
	c.goOn()
	c.expect("got interrupt")
	for line := range c.lines { // The command may still have seen the second one.
		if line != "got interrupt" {
			if line != "ended true 130 <nil>" {
				t.Fatalf("got %q", line)
			}
			return
		}
	}
}

func TestRunChild_InterruptNeverEndsAnInteractiveCommand(t *testing.T) {
	c := newChildTest(t, "ignores", "interactive key key key")
	c.startInConsole()
	c.expect("ready")
	c.goOn()
	c.expect("got interrupt", "got interrupt", "got interrupt")
	c.expectSilence(time.Second)
}
