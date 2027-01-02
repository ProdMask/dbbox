// Package cli offers the commands of dbbox as part of another program, for example
// as "myapp db up" and "myapp db ls".
//
//	func main() {
//		dbbox.RunIfSupervisor()
//		if len(os.Args) > 1 && os.Args[1] == "db" {
//			os.Exit(cli.Run(context.Background(), os.Args[2:], cli.Config{Command: "myapp db"}))
//		}
//		// ...
//	}
//
// Before version 1.0 this API can change in every minor version.
package cli

import (
	"context"
	"io"

	"github.com/ProdMask/dbbox"
	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/cli"
)

// Config describes the program that has the commands. The zero value behaves like
// the dbbox command.
type Config struct {
	// Command is what the user types before the name of a command, such as
	// "myapp db". Help and messages show it. By default "dbbox".
	Command string
	// Version is what the version command prints, by default that of dbbox.
	Version string
	// Options has the folders and the LoadGate. With a LoadGate, up and run have the
	// flags --evidence, --allow-unmasked and --no-scan, and ask it for the dump of
	// --from. The other commands don't: with sql, exec and dsn --with-password the
	// user can write anything into a sandbox. Progress is Stderr by default.
	Options dbbox.Options

	Stdin  io.Reader // by default os.Stdin
	Stdout io.Writer // by default os.Stdout
	Stderr io.Writer // by default os.Stderr
}

// Run runs one command, such as []string{"up", "shop"}, prints what it has to say
// and returns the exit code. The update command is not part of it.
//
// When ctx is cancelled, a command stops and cleans up. Use signal.NotifyContext
// if Ctrl+C should do that.
//
// Run calls dbbox.RunIfSupervisor. A program that does anything before Run, or
// does not always call it, must call dbbox.RunIfSupervisor itself first in main.
func Run(ctx context.Context, args []string, cfg Config) int {
	dbbox.RunIfSupervisor()
	if cfg.Version == "" {
		cfg.Version = dbbox.Version()
	}
	return cli.Run(ctx, args, cli.Config{
		Command:        cfg.Command,
		Version:        cfg.Version,
		SandboxOptions: internalOptions(cfg.Options),
		Stdin:          cfg.Stdin,
		Stdout:         cfg.Stdout,
		Stderr:         cfg.Stderr,
	})
}

// internalOptions does the same as dbbox.New, which can't export it.
func internalOptions(opts dbbox.Options) sandbox.Options {
	in := sandbox.Options{
		StateDir:   opts.StateDir,
		CacheDir:   opts.CacheDir,
		RuntimeDir: opts.RuntimeDir,
		MirrorURL:  opts.MirrorURL,
		Offline:    opts.Offline,
		Progress:   opts.Progress,
	}
	if gate := opts.LoadGate; gate != nil {
		in.LoadGate = func(ctx context.Context, dumpPath string, o sandbox.GateOptions) (sandbox.GateResult, error) {
			res, err := gate(ctx, dumpPath, dbbox.GateOptions(o))
			return sandbox.GateResult{Provenance: sandbox.Provenance(res.Provenance)}, err
		}
	}
	return in
}
