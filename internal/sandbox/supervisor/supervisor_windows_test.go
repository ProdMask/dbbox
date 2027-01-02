//go:build windows

package supervisor

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
)

// --- Test 1: Windows Handle-Inheritance Leak Test ---
//
// Proves that spawnContainedDaemon (CreateProcess + STARTUPINFOEX +
// PROC_THREAD_ATTRIBUTE_HANDLE_LIST strictly limited to [NUL, error.log])
// prevents the spawned database daemon from inheriting:
//  1. Tier 1 global.lock and Tier 2 instance.lock handles,
//  2. Arbitrary open file handles even when marked bInheritHandle=1,
//  3. An external Job Object handle even when marked bInheritHandle=1,
//
// while verifying the daemon IS strictly contained in its own Job Object.
func TestWindowsHandleInheritanceLeak(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "win-handle-leak", nil)

	// 1. Hold both Tier 1 (global.lock) and Tier 2 (instance.lock) open in parent.
	glock, err := flock.Acquire(context.Background(), fix.layout.GlobalLockPath())
	if err != nil {
		t.Fatalf("acquire global.lock: %v", err)
	}
	defer func() { _ = glock.Release() }()

	ilock, err := flock.Acquire(context.Background(), fix.layout.InstanceLockPath(inst.ID))
	if err != nil {
		t.Fatalf("acquire instance.lock: %v", err)
	}
	defer func() { _ = ilock.Release() }()

	// 2. Open an extra file with bInheritHandle=1 and WITHOUT FILE_SHARE_DELETE:
	//    if the contained child inherits this handle, os.Remove(leakFile) will
	//    fail with ERROR_SHARING_VIOLATION while the child is still alive.
	leakFile := filepath.Join(t.TempDir(), "inheritable-parent-secret.txt")
	leakFileUTF16, err := windows.UTF16PtrFromString(leakFile)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}
	inheritSA := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	hLeakFile, err := windows.CreateFile(
		leakFileUTF16,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, // Intentionally no FILE_SHARE_DELETE!
		&inheritSA,
		windows.CREATE_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatalf("CreateFile(inheritable): %v", err)
	}
	leakFileClosed := false
	defer func() {
		if !leakFileClosed {
			_ = windows.CloseHandle(hLeakFile)
		}
	}()

	// 3. Create an inheritable Job Object (bInheritHandle=1, KILL_ON_JOB_CLOSE)
	//    holding a canary process. If the contained child inherits hExtraJob,
	//    closing hExtraJob in parent will NOT kill the canary while child lives.
	hExtraJob, err := windows.CreateJobObject(&inheritSA, nil)
	if err != nil {
		t.Fatalf("CreateJobObject(inheritable): %v", err)
	}
	extraJobClosed := false
	defer func() {
		if !extraJobClosed {
			_ = windows.CloseHandle(hExtraJob)
		}
	}()
	jobInfo := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	if _, err := windows.SetInformationJobObject(
		hExtraJob,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&jobInfo)),
		uint32(unsafe.Sizeof(jobInfo)),
	); err != nil {
		t.Fatalf("SetInformationJobObject(extraJob): %v", err)
	}

	canaryReady := filepath.Join(t.TempDir(), "canary.pid")
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	canaryCmd := exec.Command(exe, "__canary", "--ready-file", canaryReady)
	canaryCmd.Env = append(append([]string(nil), os.Environ()...), helperEnvVar+"=1")
	if err := canaryCmd.Start(); err != nil {
		t.Fatalf("start canary process: %v", err)
	}
	go func() { _ = canaryCmd.Wait() }()
	defer func() {
		if canaryCmd.Process != nil {
			_ = canaryCmd.Process.Kill()
		}
	}()

	canaryPID := canaryCmd.Process.Pid
	hCanary, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(canaryPID))
	if err != nil {
		t.Fatalf("OpenProcess(canary): %v", err)
	}
	if err := windows.AssignProcessToJobObject(hExtraJob, hCanary); err != nil {
		_ = windows.CloseHandle(hCanary)
		t.Fatalf("AssignProcessToJobObject(canary): %v", err)
	}
	_ = windows.CloseHandle(hCanary)
	if !waitUntil(30*time.Second, func() bool {
		_, err := os.Stat(canaryReady)
		return err == nil
	}) {
		t.Fatalf("canary process never became ready")
	}
	canaryInfo, _ := procinfo.Inspect(canaryPID)

	// 4. Spawn contained child via spawnContainedDaemon while ALL above handles are open!
	childReady := filepath.Join(t.TempDir(), "contained-child.pid")
	errLogPath := fix.layout.ErrorLogPath(inst.ID)
	daemon, err := spawnContainedDaemon(spawnConfig{
		Bin:          fix.fakeDBBin,
		Args:         []string{"__sleeper", "--ready-file", childReady},
		ErrorLogPath: errLogPath,
		CPUs:         1,
		ExtraEnv:     []string{helperEnvVar + "=1"},
	})
	if err != nil {
		t.Fatalf("spawnContainedDaemon: %v", err)
	}
	defer func() {
		_ = daemon.ForceKill()
		_ = daemon.Close()
	}()

	if !waitUntil(30*time.Second, func() bool {
		_, err := os.Stat(childReady)
		return err == nil
	}) {
		t.Fatalf("contained child never became ready")
	}

	// Verify the contained child IS inside its own Job Object.
	inJob, err := procinfo.IsProcessInJob(daemon.PID(), daemon.JobHandle())
	if err != nil || !inJob {
		t.Fatalf("expected contained child PID %d to be in its Job Object (inJob=%v err=%v)", daemon.PID(), inJob, err)
	}

	// 5. While contained child is STILL ALIVE:
	//    (a) Release instance.lock and global.lock -> immediately re-acquirable!
	if err := ilock.Release(); err != nil {
		t.Fatalf("release instance.lock: %v", err)
	}
	if err := glock.Release(); err != nil {
		t.Fatalf("release global.lock: %v", err)
	}

	ilock2, acquired, err := flock.TryAcquire(fix.layout.InstanceLockPath(inst.ID))
	if err != nil || !acquired {
		t.Fatalf("instance.lock could not be re-acquired while contained child is alive (acquired=%v err=%v)", acquired, err)
	}
	_ = ilock2.Release()

	glock2, acquired, err := flock.TryAcquire(fix.layout.GlobalLockPath())
	if err != nil || !acquired {
		t.Fatalf("global.lock could not be re-acquired while contained child is alive (acquired=%v err=%v)", acquired, err)
	}
	_ = glock2.Release()

	//    (b) Close parent's inheritable file handle -> deleting file MUST succeed
	//        immediately while child is alive (fails with ERROR_SHARING_VIOLATION if leaked!).
	if err := windows.CloseHandle(hLeakFile); err != nil {
		t.Fatalf("close hLeakFile: %v", err)
	}
	leakFileClosed = true
	if err := os.Remove(leakFile); err != nil {
		t.Fatalf("handle inheritance leak: could not remove parent file while contained child is alive: %v", err)
	}

	//    (c) Close parent's inheritable Job handle -> canary MUST die immediately
	//        while contained child is still alive (proves child did NOT inherit hExtraJob!).
	if err := windows.CloseHandle(hExtraJob); err != nil {
		t.Fatalf("close hExtraJob: %v", err)
	}
	extraJobClosed = true
	canaryDied := waitUntil(30*time.Second, func() bool {
		return !procinfo.IsAlive(canaryPID, canaryInfo.StartID)
	})
	if !canaryDied {
		t.Fatalf("Job handle inheritance leak: canary PID %d remained alive after parent closed hExtraJob while contained child is alive", canaryPID)
	}

	// Confirm the contained child itself is still alive until we explicitly stop it.
	if !procinfo.IsAlive(daemon.PID(), daemon.StartID()) {
		t.Fatalf("contained child unexpectedly died early")
	}

	// Verify strict teardown succeeds cleanly.
	if err := daemon.ForceKill(); err != nil {
		t.Fatalf("daemon.ForceKill: %v", err)
	}
	if err := daemon.Close(); err != nil {
		t.Fatalf("daemon.Close: %v", err)
	}
	if procinfo.IsAlive(daemon.PID(), daemon.StartID()) {
		t.Fatalf("contained child remained alive after ForceKill+Close")
	}
}

func TestWindowsOwnerOnlyLogsAndDirs(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "win-log-dacl", nil)
	mgr := fix.newManager()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	rt, err := mgr.StartDetached(ctx, inst, 0)
	if err != nil {
		t.Fatalf("StartDetached: %v", err)
	}
	defer stopInstanceCleanup(t, mgr, inst, rt.Port)

	// Verify logs/ and tmp/ pass handle-based VerifyNoSymlinkDir (protected owner-only DACL).
	for _, dir := range []string{fix.layout.LogsDir(inst.ID), fix.layout.TmpDir(inst.ID)} {
		if err := sandbox.VerifyNoSymlinkDir(dir); err != nil {
			t.Fatalf("VerifyNoSymlinkDir(%q) failed: %v", dir, err)
		}
	}

	// Verify error.log and supervisor.log have protected owner-only DACLs (no Users/Everyone).
	for _, logPath := range []string{fix.layout.ErrorLogPath(inst.ID), fix.layout.SupervisorLogPath(inst.ID)} {
		assertProtectedOwnerOnlyFileDACL(t, logPath)
	}

	// Verify openOwnerOnlyAppendLog rejects a directory placed at the log path.
	dirAsLog := filepath.Join(t.TempDir(), "not-a-file")
	if err := os.MkdirAll(dirAsLog, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if _, err := openOwnerOnlyAppendLog(dirAsLog); err == nil {
		t.Fatalf("expected openOwnerOnlyAppendLog to reject directory at log path")
	}
}

func assertProtectedOwnerOnlyFileDACL(t *testing.T, path string) {
	t.Helper()
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatalf("UTF16PtrFromString(%q): %v", path, err)
	}
	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	h, err := windows.CreateFile(p16, windows.READ_CONTROL, shareAll, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatalf("CreateFile(%q): %v", path, err)
	}
	defer func() { _ = windows.CloseHandle(h) }()

	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetSecurityInfo(%q): %v", path, err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control(%q): %v", path, err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("expected SE_DACL_PROTECTED on %q", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("expected non-nil DACL on %q (err=%v)", path, err)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("GetAce(%q, %d): %v", path, i, err)
		}
		if ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE {
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if sid.IsWellKnown(windows.WinBuiltinUsersSid) || sid.IsWellKnown(windows.WinWorldSid) || sid.IsWellKnown(windows.WinAuthenticatedUserSid) {
				t.Fatalf("file %q grants access to unsafe SID %s", path, sid.String())
			}
		}
	}
}
