package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/manager"
)

var (
	helpFlag   = regexp.MustCompile(`(?m)^  (?:-(\w), )?--([a-z-]+)`)
	sourceFlag = regexp.MustCompile(`fs\.(?:\w+Var|Var)\([^,]+, "([a-z-]+)"`)
	jargon     = regexp.MustCompile(`(?i)\bCoW\b|copy-on-write|quiesc|reconcil|\bintents?\b|orphan|\bdaemon|schema v1`)
)

// allCommands has every command and subcommand.
var allCommands = []string{
	"up", "down", "ls", "inspect", "rm", "prune", "dsn", "sql", "exec", "run", "logs", "update", "version",
	"snap", "snap save", "snap restore", "snap ls", "snap rm",
	"engine", "engine install", "engine ls", "engine verify", "engine rm",
}

// runWithoutManager runs a command that must end before it opens the folders.
func runWithoutManager(line string, gate sandbox.LoadGate) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), strings.Fields(line), Config{
		SandboxOptions: sandbox.Options{LoadGate: gate},
		SelfUpdate:     &SelfUpdateConfig{},
		Stdout:         &stdout,
		Stderr:         &stderr,
		ManagerFactory: func(sandbox.Options) (*manager.Manager, error) { return nil, errors.New("started") },
	})
	return code, stdout.String(), stderr.String()
}

func TestHelpListsExactlyTheFlagsThatWork(t *testing.T) {
	sources, _ := filepath.Glob("*.go")
	known := map[string]bool{}
	for _, name := range sources {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range sourceFlag.FindAllStringSubmatch(string(src), -1) {
			known[m[1]] = true
		}
	}
	if len(known) == 0 {
		t.Skip("the source files are not here")
	}
	gate := func(context.Context, string, sandbox.GateOptions) (sandbox.GateResult, error) {
		return sandbox.GateResult{}, nil
	}
	t.Chdir(t.TempDir()) // run writes its status file although its flags are wrong
	for _, g := range []sandbox.LoadGate{nil, gate} {
		for _, command := range allCommands {
			code, help, stderr := runWithoutManager("help "+command, g)
			if code != sandbox.ExitOK || !strings.HasPrefix(help, "Usage: dbbox "+command) {
				t.Errorf("help %s: exit %d, %s%s", command, code, help, stderr)
			}
			if _, same, _ := runWithoutManager(command+" --help", g); same != help {
				t.Errorf("%s --help is not the same as help %s:\n%s", command, command, same)
			}
			if m := jargon.FindString(help); m != "" {
				t.Errorf("help %s says %q", command, m)
			}
			if command == "snap" || command == "engine" {
				continue
			}
			listed := map[string]bool{}
			for _, m := range helpFlag.FindAllStringSubmatch(help, -1) {
				listed[m[2]] = true
				if m[1] != "" {
					listed[m[1]] = true
				}
			}
			for name := range known {
				// The second flag is unknown everywhere, so that nothing starts.
				_, _, stderr := runWithoutManager(command+" --"+name+"=x --no-such-flag", g)
				if takes := !strings.Contains(stderr, "unknown flag: --"+name+"=x"); takes != listed[name] {
					t.Errorf("%s: takes --%s: %t, in its help: %t", command, name, takes, listed[name])
				}
			}
		}
	}
}

// "--flag false" would switch such a flag on and take "false" for a name.
func TestNoSwitchIsOnByDefault(t *testing.T) {
	gate := func(context.Context, string, sandbox.GateOptions) (sandbox.GateResult, error) {
		return sandbox.GateResult{}, nil
	}
	fs := newFlagSet("up")
	bindUpFlags(fs, &upFlagValues{}, true, Config{SandboxOptions: sandbox.Options{LoadGate: gate}})
	fs.VisitAll(func(f *flag.Flag) {
		if f.DefValue == "true" {
			t.Errorf("--%s is on by default", f.Name)
		}
	})
}

func TestHelpHasEveryCommand(t *testing.T) {
	_, root, _ := runWithoutManager("help", nil)
	for _, command := range allCommands {
		text := root
		if group, sub, found := strings.Cut(command, " "); found {
			_, text, _ = runWithoutManager("help "+group, nil)
			command = sub
		}
		if !regexp.MustCompile(`(?m)^  ` + command + `\b`).MatchString(text) {
			t.Errorf("no line for %q in\n%s", command, text)
		}
	}
	if m := jargon.FindString(root); m != "" {
		t.Errorf("help says %q", m)
	}
}

func TestRunRefusesFlagsThatOnlyNamedSandboxesHave(t *testing.T) {
	for _, args := range []string{"--name x", "--ttl 5m", "--idle-ttl 5m", "--recreate", "--force", "--snap-after-load x", "--keep-on-error", "--ephemeral"} {
		var stderr bytes.Buffer
		line := append(append([]string{"run"}, strings.Fields(args)...), "--", "true")
		code := Run(context.Background(), line, Config{
			Stdout:         &bytes.Buffer{},
			Stderr:         &stderr,
			ManagerFactory: func(sandbox.Options) (*manager.Manager, error) { return nil, errors.New("started") },
		})
		if code != exitNoCommand || !strings.Contains(stderr.String(), "(code 2): unknown flag: "+strings.Fields(args)[0]) || !strings.Contains(stderr.String(), "help run") {
			t.Errorf("run %s: exit %d, %s", args, code, stderr.String())
		}
	}
}
