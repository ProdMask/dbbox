package supervisor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServerGetsTheLinkedLibraries(t *testing.T) {
	fix := newTestFixture(t)
	links := filepath.Join(filepath.Dir(fix.binDir), "lib", "dbbox")
	if err := os.MkdirAll(links, 0o755); err != nil {
		t.Fatal(err)
	}
	inst := fix.createInstance(t, "linked", nil)
	mgr := fix.newManager()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rt, err := mgr.StartDetached(ctx, inst, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer stopInstanceCleanup(t, mgr, inst, rt.Port)
	env, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", rt.DBPID))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains("\x00"+string(env), "\x00LD_LIBRARY_PATH="+links) {
		t.Fatalf("no LD_LIBRARY_PATH in the environment of the server")
	}
}
