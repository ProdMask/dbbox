//go:build unix

package supervisor

import (
	"context"
	"io"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// bats and "exec 3>&1" scripts wait until nobody has such a descriptor open.
func TestSupervisorClosesInheritedDescriptors(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "inherits", nil)
	mgr := fix.newManager()

	var p [2]int
	if err := unix.Pipe(p[:]); err != nil { // Without close-on-exec, as from a shell.
		t.Fatal(err)
	}
	rt, err := mgr.StartDetached(context.Background(), inst, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer stopInstanceCleanup(t, mgr, inst, rt.Port)
	_ = unix.Close(p[1])

	_ = unix.SetNonblock(p[0], true)
	r := os.NewFile(uintptr(p[0]), "pipe")
	defer func() { _ = r.Close() }()
	_ = r.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := r.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the supervisor or the server keeps the descriptor open: %v", err)
	}
	if resp, err := fakeDBQuery(context.Background(), rt.Port, "PING"); err != nil {
		t.Fatalf("the server is gone: %q %v", resp, err)
	}
}

func runHelperUpInJob([]string) int { return 2 } // Windows only.
