package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

const serverReportEnv = "DBBOX_TEST_SERVER_REPORT"

// serverReport is what the fake server sees of the process that started it.
type serverReport struct {
	ChildEnv      string `json:"child_env"`
	Dir           string `json:"dir"`
	SupervisorDir string `json:"-"`
}

func reportFromServer() {
	path := os.Getenv(serverReportEnv)
	if path == "" {
		return
	}
	dir, _ := os.Getwd()
	b, _ := json.Marshal(serverReport{ChildEnv: os.Getenv(ChildEnv), Dir: dir})
	_ = os.WriteFile(path, b, 0o600)
}

func reportFromSupervisor() {
	if path := os.Getenv(serverReportEnv); path != "" {
		dir, _ := os.Getwd()
		_ = os.WriteFile(path+".supervisor", []byte(dir), 0o600)
	}
}

func startReportingServer(t *testing.T, fix *testFixture) serverReport {
	t.Helper()
	inst := fix.createInstance(t, "reports", nil)
	path := filepath.Join(t.TempDir(), "report.json")
	mgr := fix.newManager(serverReportEnv + "=" + path)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rt, err := mgr.StartDetached(ctx, inst, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopInstanceCleanup(t, mgr, inst, rt.Port) })
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rep serverReport
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	dir, err := os.ReadFile(path + ".supervisor")
	if err != nil {
		t.Fatal(err)
	}
	rep.SupervisorDir = string(dir)
	return rep
}

func sameDir(a, b string) bool {
	ai, aerr := os.Stat(a)
	bi, berr := os.Stat(b)
	return aerr == nil && berr == nil && os.SameFile(ai, bi)
}

// On Windows a folder can't be renamed or deleted while it is the current
// folder of a process.
func TestSupervisorAndServerLeaveTheProjectFolder(t *testing.T) {
	fix := newTestFixture(t)
	project := t.TempDir()
	t.Chdir(project)
	rep := startReportingServer(t, fix)
	if !sameDir(rep.SupervisorDir, fix.layout.StateDir) || !sameDir(rep.Dir, fix.layout.StateDir) {
		t.Errorf("supervisor in %q, server in %q, want both in %q", rep.SupervisorDir, rep.Dir, fix.layout.StateDir)
	}
	_ = os.Chdir(filepath.Dir(project)) // t.Chdir would keep the folder open.
	if err := os.Rename(project, project+"-renamed"); err != nil {
		t.Errorf("the project folder is in use: %v", err)
	}
}

func TestEphemeralServerLeavesTheProjectFolder(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "reports", func(i *sandbox.Instance) { i.Ephemeral = true })
	path := filepath.Join(t.TempDir(), "report.json")
	mgr := fix.newManager(serverReportEnv + "=" + path)
	t.Chdir(t.TempDir())
	err := mgr.RunEphemeral(context.Background(), inst, func(sandbox.RuntimeState) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rep serverReport
	if err := json.Unmarshal(b, &rep); err != nil || !sameDir(rep.Dir, fix.layout.StateDir) {
		t.Fatalf("server in %q, want %q (%v)", rep.Dir, fix.layout.StateDir, err)
	}
}

func TestServerIsNoSupervisor(t *testing.T) {
	if rep := startReportingServer(t, newTestFixture(t)); rep.ChildEnv != "" {
		t.Fatalf("the server got %s=%s", ChildEnv, rep.ChildEnv)
	}
}

func TestParseChildArgs(t *testing.T) {
	m := &Manager{Layout: sandbox.Layout{StateDir: "/a b/s", CacheDir: "/a b/c", RuntimeDir: "/r"}}
	args, env := m.childCommand([]string{"sandbox", "__supervise"}, "abcd2345", 23109)
	if env[len(env)-1] != ChildEnv+"=abcd2345" {
		t.Errorf("last variable is %q", env[len(env)-1])
	}
	id, portNum, dirs, err := ParseChildArgs(args[2:])
	if err != nil || id != "abcd2345" || portNum != 23109 || dirs != m.Layout {
		t.Fatalf("got %q %d %+v %v", id, portNum, dirs, err)
	}
	for _, bad := range [][]string{nil, {"--instance", "../x"}, {"--instance", "abcd2345", "more"}, {"--instance", "abcd2345", "--preferred-port", "70000"}} {
		if _, _, _, err := ParseChildArgs(bad); sandbox.ExitCode(err) != sandbox.ExitUsage {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestRuntimeStateHasTheSettingsOfTheStart(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "settings", func(i *sandbox.Instance) { i.RAM, i.TTL = "128M", "1h" })
	mgr := fix.newManager()
	rt, err := mgr.StartDetached(context.Background(), inst, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer stopInstanceCleanup(t, mgr, inst, rt.Port)
	if rt.Settings == nil || *rt.Settings != *sandbox.SettingsOf(inst) {
		t.Fatalf("got %+v", rt.Settings)
	}
}

func TestErrorFrameHasTheHintOnce(t *testing.T) {
	frame := errorFrame(sandbox.NewExitErrorWithHint(sandbox.ExitRuntime, "the server ended", "look into the log", errors.New("status 1")))
	if frame.Error != "the server ended: status 1" || frame.Hint != "look into the log" {
		t.Errorf("got %q and hint %q", frame.Error, frame.Hint)
	}
	wrapped := fmt.Errorf("start: %w", sandbox.NewExitErrorWithHint(sandbox.ExitRefusal, "not mine", "stop it", nil))
	if frame := errorFrame(wrapped); frame.Error != "start: not mine (hint: stop it)" || frame.Hint != "" || frame.ExitCode != sandbox.ExitRefusal {
		t.Errorf("wrapped: %+v", frame)
	}
}
