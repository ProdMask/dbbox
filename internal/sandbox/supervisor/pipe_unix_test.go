//go:build unix

package supervisor

import (
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
)

// The program that has started the sandbox is killed at the moment when the supervisor
// reports that the server is ready. Go ends a process that writes to a broken stdout,
// unless it asks for the signal.
func TestSupervisorOutlivesItsCaller(t *testing.T) {
	for _, command := range []string{"__supervise", "__watch"} {
		t.Run(command, func(t *testing.T) {
			fix := newTestFixture(t)
			inst := fix.createInstance(t, "shop", nil)
			mgr := fix.newManager()
			cmd := exec.Command(os.Args[0], command, "--instance", inst.ID)
			cmd.Env = append(os.Environ(), mgr.ExtraEnv...)
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			_ = read.Close()
			cmd.Stdout = write
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			_ = write.Close()
			ended := make(chan string, 1)
			go func() { ended <- fmt.Sprint(cmd.Wait()) }()
			t.Cleanup(func() { stopInstanceCleanup(t, mgr, inst, 0) })

			var rt sandbox.RuntimeState
			if !waitUntil(30*time.Second, func() bool {
				rt, err = sandbox.ReadRuntimeState(fix.layout.RuntimeJSONPath(inst.ID))
				return err == nil && rt.State == sandbox.StateRunning
			}) {
				t.Fatalf("not running: %+v, %v", rt, err)
			}
			select {
			case how := <-ended:
				t.Fatalf("the supervisor has ended: %s", how)
			case <-time.After(700 * time.Millisecond):
			}
			if !procinfo.IsAlive(rt.DBPID, rt.DBStartID) {
				t.Error("the server has ended")
			}
			_ = stdin.Close()
			if command == "__watch" { // it stops the server when its caller is gone
				if how := <-ended; how != "<nil>" {
					t.Errorf("the watch process ended with %s", how)
				}
			}
		})
	}
}
