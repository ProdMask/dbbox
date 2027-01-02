package manager

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestStartRemovesOptionFilesOfKilledClients(t *testing.T) {
	h := newTestHarness(t, nil)
	inst := sandbox.Instance{ID: "abcd1234", Engine: "mysql", Version: "8.4.13", EngineDir: h.eng.baseDir}
	tmp := h.mgr.Layout.TmpDir(inst.ID)
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"load-1.cnf", "sql-2.cnf", "init.sql"} {
		if err := os.WriteFile(filepath.Join(tmp, name), []byte("password=x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hooks := EngineDaemonHooks{Layout: h.mgr.Layout}
	_, _, _ = hooks.BuildStartArgs(inst, 23100, "", filepath.Join(tmp, "init.sql"))
	entries, err := os.ReadDir(tmp)
	if err != nil || len(entries) != 1 || entries[0].Name() != "init.sql" {
		t.Errorf("left in tmp: %v, %v", entries, err)
	}
}
