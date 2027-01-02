package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// Exit codes of run, exec and sql when there is no exit code of the command, as
// with "docker run".
const (
	exitNoCommand = 125 // dbbox itself failed; its own code is in the message
	exitCannotRun = 126
	exitNotFound  = 127
)

// runChild starts cmd and waits until it has ended. Ctrl+C on a terminal reaches
// the command without our help, so we only keep waiting. Every other signal is
// passed on, and a command that does not end after it is killed.
//
// interactive is for a client or shell, where Ctrl+C cancels a line and not the
// program: any number of them leaves it running.
func runChild(ctx context.Context, cmd *exec.Cmd, interactive bool) (started bool, code int, err error) {
	// Before the look at ctx, so that no signal gets lost in between.
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, childSignals()...)
	defer signal.Stop(sigs)
	if err := ctx.Err(); err != nil {
		return false, exitNoCommand, err
	}

	ownGroup := prepareChild(cmd)
	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
			return false, exitNotFound, err
		}
		return false, exitCannotRun, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	var (
		lastSig   time.Time
		asked     os.Signal // the signal that asked the command to end
		askedAt   time.Time
		killed    bool
		killTimer <-chan time.Time
		cancelled = ctx.Done()
		noSignal  <-chan time.Time
	)
	kill := func() {
		killed = true
		killChild(cmd, ownGroup)
	}
	for {
		select {
		case err := <-done:
			var ee *exec.ExitError
			switch {
			case err == nil:
				return true, sandbox.ExitOK, nil
			case killed:
				return true, 128 + int(asked.(syscall.Signal)), nil
			case errors.As(err, &ee):
				return true, childExitCode(ee), nil
			}
			return true, exitNoCommand, err

		case sig := <-sigs:
			lastSig = time.Now()
			fromKeyboard := sig == os.Interrupt || sig == syscall.SIGQUIT
			if fromKeyboard && reachesChild(ownGroup) && (interactive || !killOnSecondKey) {
				continue
			}
			if interactive && sig == os.Interrupt {
				passSignal(cmd, ownGroup, sig)
				continue
			}
			if asked != nil && time.Since(askedAt) >= sameSignalGap {
				kill()
				continue
			}
			if sig == asked {
				continue
			}
			if asked == nil {
				asked, askedAt = sig, time.Now()
			}
			passSignal(cmd, ownGroup, sig)
			if !fromKeyboard && killTimer == nil {
				killTimer = time.After(childKillDelay)
			}

		case <-killTimer:
			kill()

		case <-cancelled:
			// Most often the same signal has cancelled ctx.
			cancelled = nil
			noSignal = time.After(100 * time.Millisecond)

		case <-noSignal:
			if time.Since(lastSig) < time.Second {
				continue
			}
			asked, askedAt = syscall.SIGTERM, time.Now()
			if !passSignal(cmd, ownGroup, asked) {
				kill()
				continue
			}
			killTimer = time.After(childKillDelay)
		}
	}
}
