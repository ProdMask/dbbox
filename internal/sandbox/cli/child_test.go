package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	childRoleEnv = "DBBOX_TEST_CHILD_ROLE"
	childWhatEnv = "DBBOX_TEST_CHILD_WHAT" // what the parent role starts
	childWaysEnv = "DBBOX_TEST_CHILD_WAYS" // "interactive", "short"
	childGoEnv   = "DBBOX_TEST_CHILD_GO"   // the file that tells the parent to go on
)

// whenTold calls do as soon as the test has called goOn.
func whenTold(do func()) {
	go func() {
		for range 6000 {
			if _, err := os.Stat(os.Getenv(childGoEnv)); err == nil {
				do()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
}

// ChildTestMain plays the parts of the signal tests, each in its own process:
// the parent is dbbox, the others are commands that a user gives to it.
func ChildTestMain() {
	role := os.Getenv(childRoleEnv)
	if role == "" {
		return
	}
	prepareChildTest()
	switch role {
	case "parent":
		ways := os.Getenv(childWaysEnv)
		if strings.Contains(ways, "short") {
			childKillDelay = 500 * time.Millisecond
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if strings.Contains(ways, "cancel") {
			ctx, stop = context.WithCancel(context.Background())
			defer stop()
			whenTold(stop)
		}
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), childRoleEnv+"="+os.Getenv(childWhatEnv))
		cmd.Stdin, cmd.Stdout = os.Stdin, os.Stdout
		started, code, err := runChild(ctx, cmd, strings.Contains(ways, "interactive"))
		fmt.Printf("ended %v %d %v\n", started, code, err)
	case "plain":
		fmt.Println("ready")
		time.Sleep(time.Minute)
	case "cleans", "ignores":
		sigs := make(chan os.Signal, 8)
		signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		fmt.Println("ready")
		for deadline := time.After(time.Minute); ; {
			select {
			case <-deadline:
				os.Exit(1)
			case sig := <-sigs:
				fmt.Println("got", sig)
				if role == "cleans" {
					time.Sleep(time.Second)
					// Another one of the same meanwhile would be a second request.
					for len(sigs) > 0 {
						fmt.Println("got", <-sigs, "again")
					}
					fmt.Println("cleaned")
					os.Exit(7)
				}
			}
		}
	case "shell": // like sh -c "command; more"
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), childRoleEnv+"=cleans")
		cmd.Stdin, cmd.Stdout = os.Stdin, os.Stdout
		_ = cmd.Run()
	}
	os.Exit(0)
}

type childTest struct {
	t      *testing.T
	cmd    *exec.Cmd
	lines  chan string
	goFile string
}

func newChildTest(t *testing.T, what, ways string) *childTest {
	goFile := filepath.Join(t.TempDir(), "go")
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), childRoleEnv+"=parent", childWhatEnv+"="+what, childWaysEnv+"="+ways, childGoEnv+"="+goFile)
	return &childTest{t: t, cmd: cmd, lines: make(chan string, 100), goFile: goFile}
}

func (c *childTest) goOn() {
	c.t.Helper()
	if err := os.WriteFile(c.goFile, nil, 0o600); err != nil {
		c.t.Fatal(err)
	}
}

func (c *childTest) read(out io.Reader) {
	go func() {
		defer close(c.lines)
		for s := bufio.NewScanner(out); s.Scan(); {
			c.lines <- strings.TrimSpace(s.Text())
		}
	}()
}

func (c *childTest) start() {
	c.t.Helper()
	out, err := c.cmd.StdoutPipe()
	if err != nil {
		c.t.Fatal(err)
	}
	stdin, err := c.cmd.StdinPipe()
	if err != nil {
		c.t.Fatal(err)
	}
	if err := c.cmd.Start(); err != nil {
		c.t.Fatal(err)
	}

	c.t.Cleanup(func() {
		_ = c.cmd.Process.Kill()
		_ = stdin.Close()
		_ = c.cmd.Wait()
	})
	c.read(out)
}

// expect reads the next lines of the parent and its commands.
func (c *childTest) expect(want ...string) {
	c.t.Helper()
	for _, w := range want {
		select {
		case got, ok := <-c.lines:
			if !ok || got != w {
				c.t.Fatalf("got %q (more: %v), want %q", got, ok, w)
			}
		case <-time.After(30 * time.Second):
			c.t.Fatalf("no output, want %q", w)
		}
	}
}

// expectTogether reads lines that two processes write at the same moment.
func (c *childTest) expectTogether(want ...string) {
	c.t.Helper()
	var got []string
	for range want {
		select {
		case line := <-c.lines:
			got = append(got, line)
		case <-time.After(30 * time.Second):
			c.t.Fatalf("got %q, want %q", got, want)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		c.t.Fatalf("got %q, want %q", got, want)
	}
}

// expectSilence checks that nothing happens for a while.
func (c *childTest) expectSilence(d time.Duration) {
	c.t.Helper()
	select {
	case got := <-c.lines:
		c.t.Fatalf("got %q, want no output", got)
	case <-time.After(d):
	}
}

func TestRunChild_NotStartedAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started, _, err := runChild(ctx, exec.Command(os.Args[0]), false)
	if started || err == nil {
		t.Fatalf("started=%v err=%v, want an error and no process", started, err)
	}
}

func TestRunChild_CancelWithoutSignalEndsTheCommand(t *testing.T) {
	c := newChildTest(t, "plain", "cancel")
	c.start()
	c.expect("ready")
	c.goOn()
	c.expect("ended true 143 <nil>")
}
