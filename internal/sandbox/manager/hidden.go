package manager

import (
	"context"
	"os"
	"slices"
	"strings"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/supervisor"
)

// RunIfSupervisor must be the first call in main, or in TestMain for tests, of
// every program that starts sandboxes with this package. Each sandbox is
// supervised by a copy of the program in the background. In that copy
// RunIfSupervisor does the work and ends the process. Otherwise it returns at
// once.
//
// Programs that pass all their arguments to cli.Run don't need it.
func RunIfSupervisor() {
	if os.Getenv(supervisor.ChildEnv) == "" {
		return
	}
	first := slices.Index(os.Args, "--instance")
	if first < 2 {
		return
	}
	os.Exit(sandbox.ExitCode(runHiddenCommand(os.Args[first-1], os.Args[first:])))
}

func runHiddenCommand(command string, args []string) error {
	instanceID, preferredPort, dirs, err := supervisor.ParseChildArgs(args)
	if err != nil {
		return err
	}
	mgr, err := New(sandbox.Options{StateDir: dirs.StateDir, CacheDir: dirs.CacheDir, RuntimeDir: dirs.RuntimeDir})
	if err != nil {
		return err
	}
	if strings.HasSuffix(command, "watch") {
		return mgr.RunWatchdogLoop(context.Background(), instanceID, preferredPort)
	}
	return mgr.RunSupervisorLoop(context.Background(), instanceID, preferredPort)
}
