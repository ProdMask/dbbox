package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/cli"
)

// version may be set at build time via -ldflags "-X main.version=vX.Y.Z".
var version = ""

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ver := version
	if ver == "" {
		ver = sandbox.Version
	}

	code := cli.Run(ctx, os.Args[1:], cli.Config{
		AppName: "dbbox",
		Version: ver,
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
