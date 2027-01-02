package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/cli"
)

// version may be set at build time via -ldflags "-X main.version=vX.Y.Z".
var version = ""

// programVersion returns what the release build linked in, or else the module
// version that Go records ("go install ...@v0.1.0").
func programVersion(linked string, info *debug.BuildInfo) string {
	if linked != "" {
		return linked
	}
	if info != nil && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return sandbox.Version
}

// signalContext is cancelled when the user or the system ends the command, so that
// it can stop its server and delete what is half done.
func signalContext() (context.Context, context.CancelFunc) {
	ctx, stopInterrupt := signal.NotifyContext(context.Background(), os.Interrupt)
	ctx, stopTerm := signal.NotifyContext(ctx, syscall.SIGTERM)
	ctx, stopHangup := hangupContext(ctx)

	// After that another Ctrl+C ends the process at once, in case something does not
	// react to the first signal. SIGTERM does so a second later: "timeout" sends it
	// twice at the same moment.
	context.AfterFunc(ctx, stopInterrupt)
	context.AfterFunc(ctx, func() { time.AfterFunc(time.Second, stopTerm) })
	return ctx, func() {
		stopHangup()
		stopTerm()
		stopInterrupt()
	}
}

func main() {
	ctx, stop := signalContext()
	defer stop()

	info, _ := debug.ReadBuildInfo()
	code := cli.Run(ctx, os.Args[1:], cli.Config{
		Command: "dbbox",
		Version: programVersion(version, info),
		SandboxOptions: sandbox.Options{
			SelfCmd: []string{"__supervise"},
		},
		SelfUpdate: &cli.SelfUpdateConfig{
			Repo:       "ProdMask/dbbox",
			BinaryName: "dbbox",
		},
	})
	os.Exit(code)
}
