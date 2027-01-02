//go:build unix

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

// hangupContext is cancelled when the terminal is closed or the program that reads
// stdout has ended. A closed terminal often sends SIGHUP more than once, so it never
// ends the process by itself.
func hangupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	cancelOnBrokenStdout(cancel)
	if signal.Ignored(syscall.SIGHUP) { // nohup
		return ctx, cancel
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGHUP)
	return ctx, func() {
		stop()
		cancel()
	}
}

// cancelOnBrokenStdout calls cancel when the program that reads stdout has ended.
// By default the next write would kill dbbox, which could not clean up then.
func cancelOnBrokenStdout(cancel func()) {
	if signal.Ignored(syscall.SIGPIPE) {
		return
	}
	broken := make(chan os.Signal, 1)
	signal.Notify(broken, syscall.SIGPIPE)
	go func() {
		// The signal comes for every pipe and socket, not only for stdout.
		for range broken {
			stdout := []unix.PollFd{{Fd: 1, Events: unix.POLLHUP}} // macOS tells only what it is asked for
			if n, err := unix.Poll(stdout, 0); err == nil && n > 0 && stdout[0].Revents&(unix.POLLERR|unix.POLLHUP) != 0 {
				cancel()
				return
			}
		}
	}()
}
