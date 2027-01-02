package supervisor

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// ChildEnv is set for a copy of this program that was started to supervise a
// sandbox. Its value is the instance ID.
const ChildEnv = "DBBOX_SUPERVISE_CHILD"

const childHint = "a program that uses this library must call dbbox.RunIfSupervisor() first in main or TestMain"

// RefuseInChild returns an error in a copy of this program that was started as a
// supervisor but does something else. Without it a program that ignores the
// hidden command would start itself again and again.
func RefuseInChild() error {
	id := os.Getenv(ChildEnv)
	if id == "" {
		return nil
	}
	return sandbox.NewExitErrorWithHint(
		sandbox.ExitUsage,
		fmt.Sprintf("this process was started to supervise sandbox %s and can't start another one", id),
		childHint,
		nil,
	)
}

// becomeSupervisor drops what this process has got from its parent and must not
// keep or pass on to the server.
func becomeSupervisor() {
	_ = os.Unsetenv(ChildEnv)
	closeInheritedFiles()
	surviveBrokenPipe()
}

// childCommand returns the arguments and the environment for a copy of this
// program that runs the hidden command cmd. The folders are passed on because
// the copy may resolve others: from options, or from a relative path.
func (m *Manager) childCommand(cmd []string, instanceID string, preferredPort int) (args, env []string) {
	args = append(args, cmd...)
	args = append(args,
		"--instance", instanceID,
		"--state-dir", m.Layout.StateDir,
		"--cache-dir", m.Layout.CacheDir,
		"--runtime-dir", m.Layout.RuntimeDir,
	)
	if preferredPort > 0 {
		args = append(args, "--preferred-port", strconv.Itoa(preferredPort))
	}
	env = append(os.Environ(), m.ExtraEnv...)
	return args, append(env, ChildEnv+"="+instanceID)
}

// ParseChildArgs reads what follows the hidden command.
func ParseChildArgs(args []string) (instanceID string, preferredPort int, dirs sandbox.Layout, err error) {
	fs := flag.NewFlagSet("supervisor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&instanceID, "instance", "", "")
	fs.IntVar(&preferredPort, "preferred-port", 0, "")
	fs.StringVar(&dirs.StateDir, "state-dir", "", "")
	fs.StringVar(&dirs.CacheDir, "cache-dir", "", "")
	fs.StringVar(&dirs.RuntimeDir, "runtime-dir", "", "")
	switch err := fs.Parse(args); {
	case err != nil:
		return "", 0, sandbox.Layout{}, sandbox.NewExitError(sandbox.ExitUsage, err.Error(), nil)
	case fs.NArg() > 0:
		return "", 0, sandbox.Layout{}, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("unexpected argument %q", fs.Arg(0)), nil)
	case !sandbox.IsInstanceID(instanceID):
		return "", 0, sandbox.Layout{}, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid --instance %q", instanceID), nil)
	case preferredPort < 0 || preferredPort > 65535:
		return "", 0, sandbox.Layout{}, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid --preferred-port %d", preferredPort), nil)
	}
	return instanceID, preferredPort, dirs, nil
}

// noFrameError explains why a child did not report anything. logStart is the
// size of the supervisor log before the child was started: a supervisor writes
// to it first of all.
func (m *Manager) noFrameError(instanceID string, logStart int64, msg string, cause error) error {
	if tail := strings.TrimSpace(readLogTail(m.Layout.SupervisorLogPath(instanceID), logStart, 2048)); tail != "" {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("%s: %s", msg, tail), cause)
	}
	return sandbox.NewExitErrorWithHint(sandbox.ExitRuntime, msg, childHint, cause)
}
