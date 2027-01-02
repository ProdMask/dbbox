package manager

import (
	"bytes"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
)

func TestNew_PassesProgressToTheEngine(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	mgr, err := New(sandbox.Options{CacheDir: dir, StateDir: dir, RuntimeDir: dir, Progress: &out})
	if err != nil {
		t.Fatal(err)
	}
	if em := mgr.EngineManager.(*engine.Manager); em.Progress != &out {
		t.Fatalf("Progress = %v", em.Progress)
	}
}
