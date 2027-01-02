//go:build windows

package procinfo

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestIsProcessInJobWindows(t *testing.T) {
	// Querying with jobHandle == 0 checks membership in any job and must succeed.
	if _, err := IsProcessInJob(os.Getpid(), 0); err != nil {
		t.Fatalf("IsProcessInJob(self, 0) failed: %v", err)
	}

	// Current process must not belong to a freshly created empty job object.
	hJob, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatalf("CreateJobObject failed: %v", err)
	}
	defer func() { _ = windows.CloseHandle(hJob) }()

	inJob, err := IsProcessInJob(os.Getpid(), uintptr(hJob))
	if err != nil {
		t.Fatalf("IsProcessInJob(self, hJob) failed: %v", err)
	}
	if inJob {
		t.Fatalf("expected current process not to be in freshly created empty job")
	}

	// Nonexistent and non-positive PIDs must return (false, nil).
	for _, pid := range []int{0, -1, 99999991} {
		inJob, err := IsProcessInJob(pid, uintptr(hJob))
		if err != nil {
			t.Fatalf("IsProcessInJob(%d, hJob) unexpected error: %v", pid, err)
		}
		if inJob {
			t.Fatalf("IsProcessInJob(%d, hJob) = true, want false", pid)
		}
	}
}
