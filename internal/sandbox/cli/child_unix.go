//go:build unix

package cli

import (
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// killOnSecondKey: a command that ignores Ctrl+C can be ended with Ctrl+\.
const killOnSecondKey = false

var (
	// childKillDelay is how long a command may take to end after a signal.
	childKillDelay = 10 * time.Second
	// sameSignalGap: signals closer together are one request. "timeout" for
	// example signals first dbbox and then its whole process group.
	sameSignalGap = time.Second
)

func childSignals() []os.Signal {
	sigs := []os.Signal{os.Interrupt, syscall.SIGQUIT, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) { // nohup
		sigs = append(sigs, syscall.SIGHUP)
	}
	return sigs
}

// prepareChild gives the command a process group of its own, so that a signal
// reaches everything it has started. A command that reads from the terminal
// stays in our group: only one group at a time may read and get Ctrl+C.
func prepareChild(cmd *exec.Cmd) (ownGroup bool) {
	if isTerminal(cmd.Stdin) {
		return false
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return true
}

func isTerminal(stdin io.Reader) bool {
	f, ok := stdin.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	return err == nil
}

// inForeground reports whether the keys of our terminal go to our process group.
func inForeground() bool {
	tty, err := unix.Open("/dev/tty", unix.O_RDONLY|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(tty) }()
	group, err := unix.IoctlGetInt(tty, unix.TIOCGPGRP)
	return err == nil && group == unix.Getpgrp()
}

// reachesChild reports whether the terminal has sent the signal of a key like
// Ctrl+C to the command, too.
func reachesChild(ownGroup bool) bool {
	return !ownGroup && inForeground()
}

// passSignal reports whether the command can be told at all.
func passSignal(cmd *exec.Cmd, ownGroup bool, sig os.Signal) bool {
	if ownGroup {
		_ = unix.Kill(-cmd.Process.Pid, sig.(syscall.Signal))
	} else {
		_ = cmd.Process.Signal(sig)
	}
	return true
}

func killChild(cmd *exec.Cmd, ownGroup bool) {
	passSignal(cmd, ownGroup, syscall.SIGKILL)
}
