//go:build windows

package cli

import (
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const killOnSecondKey = true

var (
	// childKillDelay counts from the moment the console window was closed.
	// Windows ends us 5 seconds after that, and the server has to stop, too.
	childKillDelay = 2 * time.Second
	sameSignalGap  time.Duration
)

// childSignals: Windows reports Ctrl+C and Ctrl+Break as os.Interrupt and a
// closed console window as SIGTERM. The command gets the same event.
func childSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}

func prepareChild(*exec.Cmd) (ownGroup bool) { return false }

func isTerminal(stdin io.Reader) bool {
	f, ok := stdin.(*os.File)
	if !ok {
		return false
	}
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}

func reachesChild(bool) bool { return true }

// passSignal reports whether the command can be told at all.
func passSignal(*exec.Cmd, bool, os.Signal) bool { return false }

func killChild(cmd *exec.Cmd, _ bool) { _ = cmd.Process.Kill() }
