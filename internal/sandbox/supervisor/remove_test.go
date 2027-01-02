package supervisor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
)

func lockInstance(t *testing.T, layout sandbox.Layout, id string) *flock.FileLock {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	lock, err := flock.Acquire(ctx, layout.InstanceLockPath(id))
	if err != nil {
		t.Fatalf("instance lock of %s: %v", id, err)
	}
	return lock
}

func TestRemoveInstanceForgetsNamesAndPorts(t *testing.T) {
	fix := newTestFixture(t)
	gone, other := fix.createInstance(t, "gone", nil), fix.createInstance(t, "other", nil)
	if err := sandbox.WriteNamesRegistry(fix.layout.NamesPath(), sandbox.NamesRegistry{Names: map[string]string{
		"gone": gone.ID, "alias": gone.ID, "other": other.ID,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.WritePortsRegistry(fix.layout.PortsPath(), sandbox.PortsRegistry{Ports: map[int]sandbox.PortReservation{
		23100: {InstanceID: gone.ID}, 23101: {InstanceID: other.ID}, 23102: {InstanceID: gone.ID},
	}}); err != nil {
		t.Fatal(err)
	}

	warning, err := RemoveInstance(context.Background(), fix.layout, gone.ID, lockInstance(t, fix.layout, gone.ID))
	if err != nil || warning != "" {
		t.Fatalf("RemoveInstance = %q, %v", warning, err)
	}

	names, err := sandbox.ReadNamesRegistry(fix.layout.NamesPath())
	if err != nil || len(names.Names) != 1 || names.Names["other"] != other.ID {
		t.Errorf("names = %v, %v, want only other", names.Names, err)
	}
	ports, err := sandbox.ReadPortsRegistry(fix.layout.PortsPath())
	if err != nil || len(ports.Ports) != 1 || ports.Ports[23101].InstanceID != other.ID {
		t.Errorf("ports = %v, %v, want only 23101", ports.Ports, err)
	}
	entries, err := os.ReadDir(filepath.Join(fix.layout.StateDir, "i"))
	if err != nil || len(entries) != 1 || entries[0].Name() != other.ID {
		t.Errorf("i/ has %v, %v, want only %s", entries, err, other.ID)
	}
	// The lock is free and its file stays.
	_ = lockInstance(t, fix.layout, gone.ID).Release()
}

func TestRemoveInstanceRefuses(t *testing.T) {
	self, err := procinfo.Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		file, content, want string
	}{
		"server alive":        {"runtime.json", "", "still uses"},
		"newer runtime.json":  {"runtime.json", `{"schema_version": 2}`, "newer version"},
		"newer instance.json": {"instance.json", `{"schema_version": 2}`, "newer version"},
		"foreign id":          {"instance.json", `{"schema_version": 1, "id": "abcd2222"}`, "copy of another sandbox"},
	} {
		t.Run(name, func(t *testing.T) {
			fix := newTestFixture(t)
			inst := fix.createInstance(t, "box", nil)
			path := filepath.Join(fix.layout.InstanceDir(inst.ID), tc.file)
			if tc.content == "" {
				err = sandbox.WriteRuntimeState(path, sandbox.RuntimeState{State: sandbox.StateStopped, DBPID: self.PID, DBStartID: self.StartID})
			} else {
				err = os.WriteFile(path, []byte(tc.content), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}

			_, err := RemoveInstance(context.Background(), fix.layout, inst.ID, lockInstance(t, fix.layout, inst.ID))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(fix.layout.CredentialsPath(inst.ID)); err != nil {
				t.Errorf("something was deleted: %v", err)
			}
			_ = lockInstance(t, fix.layout, inst.ID).Release()
		})
	}

	fix := newTestFixture(t)
	if _, err := RemoveInstance(context.Background(), fix.layout, "../../..", lockInstance(t, fix.layout, "abcd2222")); err == nil {
		t.Error("an invalid ID was accepted")
	}
}

// A supervisor that waits for the lock of an instance must not keep a file in
// its folder open: Windows would refuse to rename the folder.
func TestSupervisorLogDoesNotBlockRemoval(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "logged", nil)
	logf := fix.newManager().supervisorLogger(inst.ID)
	logf("waiting")
	data, err := os.ReadFile(fix.layout.SupervisorLogPath(inst.ID))
	if err != nil || !strings.HasSuffix(string(data), " waiting\n") {
		t.Fatalf("supervisor.log = %q, %v", data, err)
	}

	if _, err := RemoveInstance(context.Background(), fix.layout, inst.ID, lockInstance(t, fix.layout, inst.ID)); err != nil {
		t.Fatal(err)
	}
	logf("too late")
	if _, err := os.Stat(fix.layout.InstanceDir(inst.ID)); err == nil {
		t.Error("the log line brought the folder back")
	}
}

// "down" frees the port after it has released the instance lock. By then
// another "up" may have reserved the same port for the same sandbox.
func TestReleasePortKeepsTheReservationOfANewSupervisor(t *testing.T) {
	fix := newTestFixture(t)
	mgr := fix.newManager()
	self, err := procinfo.Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := sandbox.WritePortsRegistry(fix.layout.PortsPath(), sandbox.PortsRegistry{Ports: map[int]sandbox.PortReservation{
		23100: {InstanceID: "abcd2222", SupervisorPID: self.PID, SupervisorStartID: self.StartID},
		23101: {InstanceID: "abcd2222", SupervisorPID: 99999991, SupervisorStartID: "1"},
	}}); err != nil {
		t.Fatal(err)
	}
	for _, num := range []int{23100, 23101} {
		if err := mgr.ReleasePort(context.Background(), num, "abcd2222"); err != nil {
			t.Fatal(err)
		}
	}
	ports, err := sandbox.ReadPortsRegistry(fix.layout.PortsPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ports.Ports[23100]; !ok {
		t.Error("the port of a running supervisor was released")
	}
	if _, ok := ports.Ports[23101]; ok {
		t.Error("the port of a dead supervisor is still reserved")
	}
}
