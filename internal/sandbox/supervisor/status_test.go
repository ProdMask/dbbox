package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/internal/proctest"
)

// Without a start id the PID alone proves nothing: the data folder decides.
func TestStatusWithoutStartID(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "no-start-id", nil)
	mgr := fix.newManager()

	if err := os.WriteFile(filepath.Join(fix.layout.DataDir(inst.ID), "ibdata1"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := fmt.Sprintf(`{"schema_version": 1, "state": "running", "port": 23100, "db_pid": %d}`, os.Getpid())
	if err := os.WriteFile(fix.layout.RuntimeJSONPath(inst.ID), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	rt, err := mgr.Status(context.Background(), inst)
	if err != nil || rt.State != sandbox.StateCrashed {
		t.Fatalf("Status = %q, %v, want crashed: no server uses the folder", rt.State, err)
	}
	if _, running := mgr.checkAlreadyRunning(inst.ID); running {
		t.Fatal("checkAlreadyRunning took a foreign process for the server")
	}
}

// A damaged runtime.json must not lock the user out of the data: without a
// running server the next start writes a new one.
func TestStatusWithDamagedRuntimeJSON(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "damaged", nil)
	mgr := fix.newManager()
	path := fix.layout.RuntimeJSONPath(inst.ID)
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}

	rt, err := mgr.Status(context.Background(), inst)
	if err != nil || rt.State != sandbox.StateCrashed || rt.LastCrashSummary == "" {
		t.Errorf("no server: Status = %+v, %v, want crashed with a summary", rt, err)
	}
	server := proctest.StartServer(t, fix.layout.DataDir(inst.ID))
	if rt, err := mgr.Status(context.Background(), inst); err == nil {
		t.Errorf("server runs: Status = %+v, want an error: its port is unknown", rt)
	}
	proctest.StopServer(server)

	if err := os.WriteFile(path, []byte(`{"schema_version": 2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Status(context.Background(), inst); !errors.Is(err, sandbox.ErrNewerState) {
		t.Errorf("newer file: err = %v, want ErrNewerState", err)
	}

	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	started, err := mgr.StartDetached(context.Background(), inst, 0)
	if err != nil {
		t.Fatalf("start with a damaged runtime.json: %v", err)
	}
	stopInstanceCleanup(t, mgr, inst, started.Port)
}
