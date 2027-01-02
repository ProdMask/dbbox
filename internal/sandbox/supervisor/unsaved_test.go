package supervisor

import (
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
)

// unwritable makes every change of runtime.json fail, as a full disk does, until
// the returned function is called.
func unwritable(t *testing.T, layout sandbox.Layout, id string) (restore func()) {
	t.Helper()
	if runtime.GOOS == "windows" {
		f, err := os.Open(layout.RuntimeJSONPath(id)) // nobody can replace an open file
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return func() { _ = f.Close() }
	}
	if os.Geteuid() == 0 {
		t.Skip("root can write everywhere")
	}
	dir := layout.InstanceDir(id)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	restore = func() { _ = os.Chmod(dir, 0o700) }
	t.Cleanup(restore)
	return restore
}

// A full disk is often the reason for "down" and "rm --force".
func TestStopWhenTheStateCannotBeSaved(t *testing.T) {
	for name, tc := range map[string]struct {
		opts     StopOpts
		wantWarn bool
	}{
		"down":        {StopOpts{Fast: true, Timeout: 20 * time.Second}, true},
		"rm --force":  {StopOpts{Fast: true, Force: true, Delete: true, Timeout: 20 * time.Second}, false},
		"failed load": {StopOpts{Discard: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fix := newTestFixture(t)
			mgr, inst, rt := startSandbox(t, fix, nil)
			var warnings []string
			mgr.Warn = func(msg string) { warnings = append(warnings, msg) }
			restore := unwritable(t, fix.layout, inst.ID)
			if _, err := stopLocked(t, mgr, inst, tc.opts); err != nil {
				t.Errorf("Stop = %v", err)
			}
			if procinfo.IsAlive(rt.DBPID, rt.DBStartID) {
				t.Error("the server still runs")
			}
			wantState(t, mgr, inst, sandbox.StateCrashed) // nothing tells that it was asked
			if got := strings.Join(warnings, "\n"); tc.wantWarn != strings.Contains(got, "could not be saved") || tc.wantWarn != strings.Contains(got, "'ls' shows the sandbox as crashed until the next 'up'") {
				t.Errorf("warnings: %q", warnings)
			}
			restore()
			waitGone(t, rt, 15*time.Second)
			if _, err := stopLocked(t, mgr, inst, tc.opts); err != nil {
				t.Errorf("Stop afterwards = %v", err)
			}
			wantState(t, mgr, inst, sandbox.StateStopped)
		})
	}
}

// The request to stop was saved, only the end was not.
func TestWarningWhenOnlyTheEndCannotBeSaved(t *testing.T) {
	fix := newTestFixture(t)
	mgr, inst, rt := startSandbox(t, fix, nil)
	now := time.Now().UTC()
	rt.StopRequestedAt = &now
	if err := sandbox.WriteRuntimeState(fix.layout.RuntimeJSONPath(inst.ID), rt); err != nil {
		t.Fatal(err)
	}
	var warnings []string
	mgr.Warn = func(msg string) { warnings = append(warnings, msg) }
	unwritable(t, fix.layout, inst.ID)
	if _, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Timeout: 20 * time.Second}); err != nil {
		t.Errorf("Stop = %v", err)
	}
	wantState(t, mgr, inst, sandbox.StateStopped)
	if got := strings.Join(warnings, "\n"); !strings.Contains(got, "could not be saved") || strings.Contains(got, "crashed") {
		t.Errorf("warnings: %q", warnings)
	}
}
