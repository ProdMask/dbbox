package supervisor

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestTemporaryPrograms(t *testing.T) {
	temp := filepath.Join(t.TempDir(), "Temp")
	elsewhere := t.TempDir()
	for path, want := range map[string]bool{
		filepath.Join(temp, "go-build1", "b001", "shop.test.exe"):      true,
		filepath.Join(temp, "unpacked", "app.exe"):                     true,
		filepath.Join(elsewhere, "go-build12", "b001", "exe", "a.exe"): true, // GOTMPDIR
		filepath.Join(elsewhere, "app.exe"):                            false,
		filepath.Join(temp+"orary", "app.exe"):                         false,
		filepath.Join(elsewhere, "my-go-build", "app.exe"):             false,
		filepath.Join(elsewhere, "go-build.exe"):                       false,
	} {
		if got := isTemporaryProgram(path, temp); got != want {
			t.Errorf("isTemporaryProgram(%s) = %t, want %t", path, got, want)
		}
	}
	if runtime.GOOS == "windows" && !isTemporaryProgram(`c:\TEMP\x\App.exe`, `C:\Temp`) {
		t.Error("upper and lower case are not the same")
	}
}

func TestOwnProgram(t *testing.T) {
	write := func(path, text string) string {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	read := func(path string) string { b, _ := os.ReadFile(path); return string(b) }
	dir, inst := t.TempDir(), t.TempDir()
	exe := write(filepath.Join(dir, "app.exe"), "one")

	for range 2 { // the second time it is there already
		own := ownProgram(exe, inst)
		if own != filepath.Join(inst, "app.exe") || read(own) != "one" {
			t.Errorf("got %s with %q", own, read(own))
		}
	}
	other := write(filepath.Join(t.TempDir(), "app.exe"), "two")
	if own := ownProgram(other, inst); read(own) != "two" || read(exe) != "one" {
		t.Errorf("another program: %q, and the first one is %q now", read(own), read(exe))
	}
	// On another drive there are no links.
	defer func() { link = os.Link }()
	link = func(string, string) error { return os.ErrPermission }
	long := write(exe, string(bytes.Repeat([]byte("x"), 1<<20)))
	own := ownProgram(long, inst)
	if read(own) != read(long) || read(other) != "two" {
		t.Errorf("the copy has %d bytes, the other program is %q", len(read(own)), read(other))
	}
	before, _ := os.Stat(own)
	if again := ownProgram(long, inst); again != own {
		t.Errorf("the second time: %s", again)
	}
	if after, _ := os.Stat(own); !os.SameFile(before, after) || !after.ModTime().Equal(before.ModTime()) {
		t.Error("the same program was copied again")
	}
	if left, _ := os.ReadDir(inst); len(left) != 1 {
		t.Errorf("left in the folder: %v", left)
	}

	gone := filepath.Join(inst, "gone")
	if got := ownProgram(exe, gone); got != exe {
		t.Errorf("for a sandbox that was removed: %s", got)
	}
	if _, err := os.Stat(gone); err == nil {
		t.Error("the folder is back")
	}
}

// Two packages called store: both test programs are store.test.exe, and both start the
// sandbox. "go test" deletes each of them when its tests are over.
func TestTwoProgramsWithTheSameName(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("other systems delete a program that runs")
	}
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "shop", nil)
	var programs []string
	start := func() sandbox.RuntimeState {
		t.Helper()
		mgr := fix.newManager()
		mgr.Executable = copySelfBinary(t, t.TempDir(), "store.test")
		programs = append(programs, mgr.Executable)
		rt, err := mgr.StartDetached(t.Context(), inst, 0)
		if err != nil {
			t.Fatal(err)
		}
		return rt
	}
	first := start()
	mgr := fix.newManager()
	t.Cleanup(func() { stopInstanceCleanup(t, mgr, inst, first.Port) })
	if second := start(); second.DBPID != first.DBPID {
		t.Errorf("there are two servers: %d and %d", first.DBPID, second.DBPID)
	}
	for _, program := range programs {
		if err := os.Remove(program); err != nil {
			t.Errorf("delete a program: %v", err)
		}
	}

	if _, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Timeout: 20 * time.Second}); err != nil {
		t.Fatal(err)
	}
	waitGone(t, first, 10*time.Second)
	start()
	if left, _ := filepath.Glob(filepath.Join(fix.layout.InstanceDir(inst.ID), "*.old*")); len(left) > 0 {
		t.Errorf("the next start leaves %v", left)
	}
}

// Windows does not delete the last name of a program file while it runs.
func TestProgramCanBeDeletedWhileItSupervises(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("other systems delete a program that runs")
	}
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "shop", nil)
	mgr := fix.newManager()
	mgr.Executable = copySelfBinary(t, fix.binDir, "app.test") // below the temp folder
	rt, err := mgr.StartDetached(t.Context(), inst, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopInstanceCleanup(t, mgr, inst, rt.Port) })
	if err := os.Remove(mgr.Executable); err != nil {
		t.Errorf("delete the program: %v", err)
	}

	// The next program of this name starts while the supervisor is just ending, and
	// "rm" comes before that one has ended.
	copySelfBinary(t, fix.binDir, "app.test")
	if _, err := stopLocked(t, mgr, inst, StopOpts{Fast: true, Timeout: 20 * time.Second}); err != nil {
		t.Fatal(err)
	}
	waiting := exec.Command(filepath.Join(fix.layout.InstanceDir(inst.ID), "app.test.exe"), "__sleeper")
	waiting.Env = append(os.Environ(), helperEnvVar+"=1")
	if err := waiting.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = waiting.Process.Kill(); _ = waiting.Wait() }()
	rt, err = mgr.StartDetached(t.Context(), inst, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(mgr.Executable); err != nil {
		t.Errorf("delete the second program: %v", err)
	}
	time.AfterFunc(time.Second, func() { _ = waiting.Process.Kill() })
	lock := lockInstance(t, fix.layout, inst.ID)
	if err := mgr.Stop(t.Context(), inst, StopOpts{Fast: true, Force: true, Delete: true}); err != nil {
		t.Fatal(err)
	}
	if warning, err := RemoveInstance(t.Context(), fix.layout, inst.ID, lock); err != nil || warning != "" {
		t.Errorf("RemoveInstance = %q, %v", warning, err)
	}
	if left, err := os.ReadDir(filepath.Join(fix.layout.StateDir, "i")); err != nil || len(left) > 0 {
		t.Errorf("left: %v, %v", left, err)
	}
}

// "rm" takes the folder away after the program has got its name there.
func TestSandboxIsRemovedBeforeItsProgramStarts(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("only Windows needs a second name")
	}
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "shop", nil)
	mgr := fix.newManager()
	mgr.Executable = copySelfBinary(t, fix.binDir, "app.test")
	defer func() { link = os.Link }()
	link = func(from, to string) error {
		err := os.Link(from, to)
		return errors.Join(err, os.Rename(filepath.Dir(to), filepath.Dir(to)+".trash"))
	}
	if _, err := mgr.StartDetached(t.Context(), inst, 0); sandbox.ReasonOf(err) != sandbox.ReasonNotFound {
		t.Errorf("StartDetached = %v (%q), want %s", err, sandbox.ReasonOf(err), sandbox.ReasonNotFound)
	}
}
