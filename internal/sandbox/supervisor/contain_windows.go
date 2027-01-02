//go:build windows

package supervisor

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
)

var (
	modKernel32                = windows.NewLazySystemDLL("kernel32.dll")
	procSetProcessAffinityMask = modKernel32.NewProc("SetProcessAffinityMask")
)

type windowsContainedDaemon struct {
	pid      int
	startID  string
	hProcess windows.Handle
	hJob     windows.Handle

	done      chan struct{}
	exitCode  int
	waitErr   error
	closeOnce sync.Once
}

// spawnContainedDaemon bypasses os/exec.Cmd and uses raw CreateProcess with
// CREATE_SUSPENDED, EXTENDED_STARTUPINFO_PRESENT, and
// PROC_THREAD_ATTRIBUTE_HANDLE_LIST strictly limited to [NUL, error.log].
// It assigns the suspended child to a non-inheritable Job Object configured
// with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE before resuming its primary thread.
func spawnContainedDaemon(cfg spawnConfig) (containedDaemon, error) {
	if cfg.Bin == "" {
		return nil, errors.New("supervisor: empty daemon binary path")
	}

	// Create non-inheritable anonymous Job Object with KILL_ON_JOB_CLOSE.
	jobSA := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 0,
	}
	hJob, err := windows.CreateJobObject(&jobSA, nil)
	if err != nil {
		return nil, fmt.Errorf("supervisor: CreateJobObject: %w", err)
	}

	jobInfo := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	if _, err := windows.SetInformationJobObject(
		hJob,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&jobInfo)),
		uint32(unsafe.Sizeof(jobInfo)),
	); err != nil {
		_ = windows.CloseHandle(hJob)
		return nil, fmt.Errorf("supervisor: SetInformationJobObject(KILL_ON_JOB_CLOSE): %w", err)
	}

	// Open ONLY NUL (stdin) and error.log (stdout+stderr) as inheritable handles.
	inheritSA := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	nulPath, err := windows.UTF16PtrFromString("NUL")
	if err != nil {
		_ = windows.CloseHandle(hJob)
		return nil, err
	}
	devNullHandle, err := windows.CreateFile(
		nulPath,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		&inheritSA,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		_ = windows.CloseHandle(hJob)
		return nil, fmt.Errorf("supervisor: open NUL handle: %w", err)
	}

	errorLogHandle, err := openOwnerOnlyAppendHandleWindows(cfg.ErrorLogPath, true)
	if err != nil {
		_ = windows.CloseHandle(devNullHandle)
		_ = windows.CloseHandle(hJob)
		return nil, err
	}

	// Declare pinner BEFORE attrList so LIFO defers run attrList.Delete()
	// strictly while pinned buffers (&handleList[0], &envBlock[0]) remain pinned.
	var pinner runtime.Pinner
	defer pinner.Unpin()

	// Restrict child handle inheritance strictly to [devNullHandle, errorLogHandle].
	attrList, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		_ = windows.CloseHandle(errorLogHandle)
		_ = windows.CloseHandle(devNullHandle)
		_ = windows.CloseHandle(hJob)
		return nil, fmt.Errorf("supervisor: NewProcThreadAttributeList: %w", err)
	}
	defer attrList.Delete()

	handleList := []windows.Handle{devNullHandle, errorLogHandle}
	pinner.Pin(&handleList[0])

	if err := attrList.Update(
		windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
		unsafe.Pointer(&handleList[0]),
		uintptr(len(handleList))*unsafe.Sizeof(handleList[0]),
	); err != nil {
		_ = windows.CloseHandle(errorLogHandle)
		_ = windows.CloseHandle(devNullHandle)
		_ = windows.CloseHandle(hJob)
		return nil, fmt.Errorf("supervisor: UpdateProcThreadAttribute(HANDLE_LIST): %w", err)
	}

	var siEx windows.StartupInfoEx
	siEx.StartupInfo.Cb = uint32(unsafe.Sizeof(siEx))
	siEx.StartupInfo.Flags = windows.STARTF_USESTDHANDLES
	siEx.StartupInfo.StdInput = devNullHandle
	siEx.StartupInfo.StdOutput = errorLogHandle
	siEx.StartupInfo.StdErr = errorLogHandle
	siEx.ProcThreadAttributeList = attrList.List()

	appUTF16, err := windows.UTF16PtrFromString(cfg.Bin)
	if err != nil {
		_ = windows.CloseHandle(errorLogHandle)
		_ = windows.CloseHandle(devNullHandle)
		_ = windows.CloseHandle(hJob)
		return nil, err
	}
	var dirUTF16 *uint16
	if cfg.Dir != "" {
		if dirUTF16, err = windows.UTF16PtrFromString(cfg.Dir); err != nil {
			_ = windows.CloseHandle(errorLogHandle)
			_ = windows.CloseHandle(devNullHandle)
			_ = windows.CloseHandle(hJob)
			return nil, err
		}
	}
	cmdLine := windows.ComposeCommandLine(append([]string{cfg.Bin}, cfg.Args...))
	cmdLineUTF16, err := windows.UTF16FromString(cmdLine)
	if err != nil {
		_ = windows.CloseHandle(errorLogHandle)
		_ = windows.CloseHandle(devNullHandle)
		_ = windows.CloseHandle(hJob)
		return nil, err
	}

	creationFlags := uint32(
		windows.CREATE_SUSPENDED |
			windows.CREATE_NO_WINDOW |
			windows.EXTENDED_STARTUPINFO_PRESENT |
			windows.NORMAL_PRIORITY_CLASS,
	)

	var envPtr *uint16
	var envBlock []uint16
	if len(cfg.ExtraEnv) > 0 {
		envBlock = buildWindowsEnvBlock(os.Environ(), cfg.ExtraEnv)
		pinner.Pin(&envBlock[0])
		envPtr = &envBlock[0]
		creationFlags |= windows.CREATE_UNICODE_ENVIRONMENT
	}

	var pi windows.ProcessInformation
	createErr := windows.CreateProcess(
		appUTF16,
		&cmdLineUTF16[0],
		nil,
		nil,
		true, // Required for PROC_THREAD_ATTRIBUTE_HANDLE_LIST; strictly bounded to handleList.
		creationFlags,
		envPtr,
		dirUTF16,
		&siEx.StartupInfo,
		&pi,
	)
	runtime.KeepAlive(&siEx)
	runtime.KeepAlive(handleList)
	runtime.KeepAlive(envBlock)

	// Immediately close parent copies of the stdio handles regardless of outcome.
	_ = windows.CloseHandle(errorLogHandle)
	_ = windows.CloseHandle(devNullHandle)

	if createErr != nil {
		_ = windows.CloseHandle(hJob)
		return nil, fmt.Errorf("supervisor: CreateProcess(%q): %w", cfg.Bin, createErr)
	}

	// Assign suspended process to Job Object before resuming; fail closed on error.
	if err := windows.AssignProcessToJobObject(hJob, pi.Process); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		_ = windows.CloseHandle(hJob)
		return nil, fmt.Errorf("supervisor: AssignProcessToJobObject: %w", err)
	}

	// Optional CPU affinity intersection while retaining NORMAL_PRIORITY_CLASS.
	if cfg.CPUs > 0 {
		if cpus, aerr := procinfo.IntersectCPUAffinity(cfg.CPUs); aerr == nil && len(cpus) > 0 {
			var mask uintptr
			for _, cpu := range cpus {
				if cpu >= 0 && cpu < bits.UintSize {
					mask |= uintptr(1) << uint(cpu)
				}
			}
			if mask != 0 {
				_, _, _ = procSetProcessAffinityMask.Call(uintptr(pi.Process), mask)
			}
		}
	}

	info, _ := procinfo.Inspect(int(pi.ProcessId))

	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		_ = windows.CloseHandle(hJob)
		return nil, fmt.Errorf("supervisor: ResumeThread: %w", err)
	}
	_ = windows.CloseHandle(pi.Thread)

	d := &windowsContainedDaemon{
		pid:      int(pi.ProcessId),
		startID:  info.StartID,
		hProcess: pi.Process,
		hJob:     hJob,
		done:     make(chan struct{}),
	}

	go func() {
		defer close(d.done)
		event, werr := windows.WaitForSingleObject(d.hProcess, windows.INFINITE)
		if werr != nil {
			d.waitErr = werr
			return
		}
		if event != windows.WAIT_OBJECT_0 {
			d.waitErr = fmt.Errorf("WaitForSingleObject returned %d", event)
			return
		}
		var code uint32
		if err := windows.GetExitCodeProcess(d.hProcess, &code); err == nil {
			d.exitCode = int(code)
		}
	}()

	return d, nil
}

func (d *windowsContainedDaemon) PID() int              { return d.pid }
func (d *windowsContainedDaemon) StartID() string       { return d.startID }
func (d *windowsContainedDaemon) JobHandle() uintptr    { return uintptr(d.hJob) }
func (d *windowsContainedDaemon) Done() <-chan struct{} { return d.done }

func (d *windowsContainedDaemon) ExitStatus() (int, error) {
	<-d.done
	return d.exitCode, d.waitErr
}

func (d *windowsContainedDaemon) ForceKill() error {
	if isDoneClosed(d.done) {
		return nil
	}
	var killErr error
	terminatedByJob := false
	if d.hJob != 0 && d.hJob != windows.InvalidHandle {
		killErr = windows.TerminateJobObject(d.hJob, 1)
		if killErr == nil {
			terminatedByJob = true
		}
	}
	if !terminatedByJob && !isDoneClosed(d.done) && d.hProcess != 0 && d.hProcess != windows.InvalidHandle {
		if perr := windows.TerminateProcess(d.hProcess, 1); perr != nil {
			if !isDoneClosed(d.done) && killErr == nil {
				killErr = perr
			}
		} else {
			killErr = nil
		}
	}
	<-d.done
	return killErr
}

// Close enforces strict Windows Job Object teardown order:
// WaitForSingleObject(hProcess) -> CloseHandle(hProcess) -> CloseHandle(hJob).
func (d *windowsContainedDaemon) Close() error {
	var firstErr error
	d.closeOnce.Do(func() {
		if !isDoneClosed(d.done) {
			_ = d.ForceKill()
		}
		<-d.done
		if d.hProcess != 0 && d.hProcess != windows.InvalidHandle {
			if err := windows.CloseHandle(d.hProcess); err != nil && firstErr == nil {
				firstErr = err
			}
			d.hProcess = windows.InvalidHandle
		}
		if d.hJob != 0 && d.hJob != windows.InvalidHandle {
			if err := windows.CloseHandle(d.hJob); err != nil && firstErr == nil {
				firstErr = err
			}
			d.hJob = windows.InvalidHandle
		}
	})
	return firstErr
}

func (m *Manager) runEphemeralOS(ctx context.Context, inst sandbox.Instance, onReady func(sandbox.RuntimeState) error) error {
	return m.runEphemeralDirect(ctx, inst, onReady)
}

func forceKillPID(pid int) error {
	if pid <= 0 {
		return nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil
		}
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	if err := windows.TerminateProcess(h, 1); err != nil {
		// Process may have exited between OpenProcess and TerminateProcess.
		if info, ierr := procinfo.Inspect(pid); ierr == nil && !info.Alive {
			return nil
		}
		return err
	}
	return nil
}

func buildWindowsEnvBlock(base, extra []string) []uint16 {
	merged := make([]string, 0, len(base)+len(extra))
	idxByKey := make(map[string]int, len(base)+len(extra))
	add := func(kv string) {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			return
		}
		key := strings.ToUpper(kv[:eq])
		if idx, exists := idxByKey[key]; exists {
			merged[idx] = kv
			return
		}
		idxByKey[key] = len(merged)
		merged = append(merged, kv)
	}
	for _, kv := range base {
		add(kv)
	}
	for _, kv := range extra {
		add(kv)
	}
	var out []uint16
	for _, kv := range merged {
		out = append(out, utf16.Encode([]rune(kv))...)
		out = append(out, 0)
	}
	if len(out) == 0 {
		out = append(out, 0)
	}
	out = append(out, 0)
	return out
}

// openOwnerOnlyAppendHandleWindows ensures the parent directory is owner-only
// without symlinks/junctions, opens path with FILE_FLAG_OPEN_REPARSE_POINT,
// verifies it is a regular disk file (not a symlink or reparse point), and
// enforces a protected owner-only DACL via sandbox.EnforceOwnerOnlyFile before
// returning the handle.
func openOwnerOnlyAppendHandleWindows(path string, inheritable bool) (windows.Handle, error) {
	if err := sandbox.EnsureOwnerOnlyDir(filepath.Dir(path)); err != nil {
		return windows.InvalidHandle, fmt.Errorf("supervisor: prepare log dir for %q: %w", path, err)
	}
	pathUTF16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("supervisor: invalid log path %q: %w", path, err)
	}
	sa := windows.SecurityAttributes{
		Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
	}
	if inheritable {
		sa.InheritHandle = 1
	}
	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	const flags = windows.FILE_ATTRIBUTE_NORMAL | windows.FILE_FLAG_OPEN_REPARSE_POINT
	h, err := windows.CreateFile(
		pathUTF16,
		windows.FILE_APPEND_DATA|windows.SYNCHRONIZE,
		shareAll,
		&sa,
		windows.OPEN_ALWAYS,
		flags,
		0,
	)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("supervisor: open log %q without following reparse points: %w", path, err)
	}

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("supervisor: inspect log attributes %q: %w", path, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("supervisor: refusing symlink or reparse point log %q", path)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("supervisor: refusing directory at log path %q", path)
	}
	ft, err := windows.GetFileType(h)
	if err != nil || ft != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("supervisor: refusing non-disk log file %q", path)
	}
	if err := sandbox.EnforceOwnerOnlyFile(path); err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("supervisor: enforce owner-only DACL on log %q: %w", path, err)
	}
	return h, nil
}

func openOwnerOnlyAppendLog(path string) (*os.File, error) {
	h, err := openOwnerOnlyAppendHandleWindows(path, false)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}
