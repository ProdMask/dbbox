//go:build windows

package supervisor

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// runHelperUpInJob starts a sandbox like a CI runner that puts every step in a job
// and ends the job with the step.
func runHelperUpInJob(args []string) int {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 1
	}
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE},
	}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return 1
	}
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		return 1
	}
	id, _ := parseHelperInstanceArgs(args)
	mgr := helperManagerFromEnv()
	inst, err := sandbox.ReadInstance(mgr.Layout.InstanceJSONPath(id))
	if err != nil {
		return 1
	}
	rt, err := mgr.StartDetached(context.Background(), inst, 0)
	if err != nil {
		_, _ = os.Stdout.WriteString(err.Error())
		return 1
	}
	if rt.StopsWithCaller {
		_, _ = os.Stdout.WriteString("stops with caller")
	}
	return 0
}

func TestStartInAJobThatKeepsItsProcesses(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "injob", nil)
	mgr := fix.newManager()
	cmd := exec.Command(os.Args[0], "__up_in_job", "--instance", inst.ID)
	cmd.Env = append(os.Environ(), mgr.ExtraEnv...)
	out, err := cmd.Output()
	if err != nil || !strings.Contains(string(out), "stops with caller") {
		t.Fatalf("got %q, %v", out, err)
	}

	rt, err := mgr.StartDetached(context.Background(), inst, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer stopInstanceCleanup(t, mgr, inst, rt.Port)
	if rt.StopsWithCaller && !jobEndsItsProcesses() {
		t.Error("warning although nothing ends the server with this test run")
	}
}
