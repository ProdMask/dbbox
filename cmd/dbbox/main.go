package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := cli.Run(ctx, os.Args[1:], cli.Config{
		AppName: "dbbox",
		Version: sandbox.Version,
		SandboxOptions: sandbox.Options{
			SelfCmd: []string{"__supervise"},
		},
	})
	os.Exit(code)
}
