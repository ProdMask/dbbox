package supervisor

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// deleteProgram deletes the file path only if no program runs from it under any name.
// So does DeleteFile on Windows Server 2022, while Windows 11 looks at this name only.
func deleteProgram(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	file, err := windows.CreateFile(name, windows.DELETE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(file) }()
	flags := uint32(windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS | windows.FILE_DISPOSITION_FORCE_IMAGE_SECTION_CHECK)
	return windows.SetFileInformationByHandle(file, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&flags)), uint32(unsafe.Sizeof(flags)))
}

// Two packages called store: both test programs are store.test.exe, and both start the
// sandbox. "go test" deletes each of them when its tests are over.
func TestTwoProgramsWithTheSameName(t *testing.T) {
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
		if err := deleteProgram(program); err != nil {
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

// Windows does not delete a program file while it runs.
func TestProgramCanBeDeletedWhileItSupervises(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "shop", nil)
	mgr := fix.newManager()
	mgr.Executable = copySelfBinary(t, fix.binDir, "app.test") // below the temp folder
	rt, err := mgr.StartDetached(t.Context(), inst, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopInstanceCleanup(t, mgr, inst, rt.Port) })
	if err := deleteProgram(mgr.Executable); err != nil {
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
	if err := deleteProgram(mgr.Executable); err != nil {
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

// "rm" takes the folder away after the program was copied there.
func TestSandboxIsRemovedBeforeItsProgramStarts(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "shop", nil)
	mgr := fix.newManager()
	mgr.Executable = copySelfBinary(t, fix.binDir, "app.test")
	t.Cleanup(func() { stopInstanceCleanup(t, mgr, inst, 0) })
	original := copyProgram
	defer func() { copyProgram = original }()
	copyProgram = func(from, to string, modTime time.Time) error {
		err := original(from, to, modTime)
		return errors.Join(err, os.Rename(filepath.Dir(to), filepath.Dir(to)+".trash"))
	}
	if _, err := mgr.StartDetached(t.Context(), inst, 0); sandbox.ReasonOf(err) != sandbox.ReasonNotFound {
		t.Errorf("StartDetached = %v (%q), want %s", err, sandbox.ReasonOf(err), sandbox.ReasonNotFound)
	}
}
