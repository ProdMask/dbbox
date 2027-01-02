//go:build darwin

package supervisor

import (
	"context"
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
)

// Nothing ends the server together with the watch process here, unlike on the other
// systems. The command that is left has to do it, or nobody could delete the folder.
func TestRunWhenItsWatchProcessIsKilled(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "eph", func(i *sandbox.Instance) { i.Ephemeral = true })
	mgr := fix.newManager()
	var rt sandbox.RuntimeState
	if err := mgr.RunEphemeral(context.Background(), inst, func(now sandbox.RuntimeState) error {
		rt = now
		return unix.Kill(rt.SupervisorPID, unix.SIGKILL)
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = forceKillPID(rt.DBPID) })
	if rt.SupervisorPID == os.Getpid() {
		t.Fatal("there was no watch process")
	}
	if procinfo.IsAlive(rt.DBPID, rt.DBStartID) {
		t.Error("the server runs on")
	}
	if warning, err := RemoveInstance(context.Background(), fix.layout, inst.ID, lockInstance(t, fix.layout, inst.ID)); err != nil || warning != "" {
		t.Errorf("RemoveInstance = %q, %v", warning, err)
	}
	if left, _ := os.ReadDir(fix.layout.StateDir + "/i"); len(left) > 0 {
		t.Errorf("left: %v", left)
	}
}
