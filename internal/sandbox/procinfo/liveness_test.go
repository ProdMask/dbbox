package procinfo

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox/internal/proctest"
)

func TestMain(m *testing.M) {
	proctest.Main()
	os.Exit(m.Run())
}

func TestCheckAndRunning(t *testing.T) {
	used, free, empty := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(free, "ibdata1"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	server := proctest.StartServer(t, used)
	info, err := Inspect(server.Process.Pid)
	if err != nil || !info.Alive || info.StartID == "" {
		t.Fatalf("Inspect(server) = %+v, %v", info, err)
	}
	pid := info.PID

	for _, tc := range []struct {
		name    string
		pid     int
		startID string
		dataDir string
		want    Liveness
		running bool
	}{
		{"same start id", pid, info.StartID, empty, Alive, true},
		{"other start id", pid, info.StartID + "1", used, Dead, false},
		{"no such process", 99999991, "1", used, Dead, false},
		{"no process recorded", 0, "", used, Dead, false},
		{"no start id, folder in use", pid, "", used, Unsure, true},
		{"no start id, folder free", pid, "", free, Unsure, false},
		{"no start id, no ibdata1", pid, "", empty, Unsure, false},
	} {
		if got := Check(tc.pid, tc.startID); got != tc.want {
			t.Errorf("%s: Check = %v, want %v", tc.name, got, tc.want)
		}
		if got := Running(tc.pid, tc.startID, tc.dataDir); got != tc.running {
			t.Errorf("%s: Running = %v, want %v", tc.name, got, tc.running)
		}
	}
}

func TestProbeDataDir(t *testing.T) {
	dir := t.TempDir()
	if err := ProbeDataDir(dir); err != nil {
		t.Fatalf("folder without ibdata1: %v", err)
	}
	server := proctest.StartServer(t, dir)
	if err := ProbeDataDir(dir); err == nil {
		t.Fatal("folder of a running server was reported as free")
	}
	proctest.StopServer(server)
	if err := ProbeDataDir(dir); err != nil {
		t.Fatalf("folder of a stopped server: %v", err)
	}
}
