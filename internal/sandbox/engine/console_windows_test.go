package engine

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestConsoleHelper is the program of TestHelperProgramsGetNoWindow. Started as
// "caller" it runs itself like a server program, which then tells how many
// processes share its console.
func TestConsoleHelper(t *testing.T) {
	const env = "DBBOX_TEST_CONSOLE"
	switch os.Getenv(env) {
	case "caller":
		out, err := runCommandWithDrain(context.Background(), os.Args[0], []string{"-test.run=^TestConsoleHelper$"}, 20*time.Second, env+"=server")
		fmt.Println(out.Stdout, err)
	case "server":
		var pids [8]uint32
		n, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleProcessList").Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
		fmt.Println("in this console:", n)
	default:
		t.Skip("only a helper")
	}
}

// Without a console of the caller, Windows would open a window for each of them.
func TestHelperProgramsGetNoWindow(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestConsoleHelper$")
	cmd.Env = append(os.Environ(), "DBBOX_TEST_CONSOLE=caller")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "in this console: 1") {
		t.Fatalf("the program shares the console of its caller: %s %v", out, err)
	}
}
