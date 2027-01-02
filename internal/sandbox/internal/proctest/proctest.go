// Package proctest lets a test binary play a database server that uses a data
// folder, in its own process like a real one.
package proctest

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const holdEnv = "DBBOX_TEST_HOLD_DATADIR"

// Main must be the first call of TestMain in packages that use StartServer.
func Main() {
	path := os.Getenv(holdEnv)
	if path == "" {
		return
	}
	if err := lockLikeInnoDB(path); err != nil {
		os.Exit(1)
	}
	_, _ = os.Stdout.WriteString("held\n")
	time.Sleep(5 * time.Minute)
	os.Exit(0)
}

// StartServer runs a process that holds ibdata1 in dataDir like InnoDB does. It
// creates the file if needed. The process ends with the test at the latest.
func StartServer(t testing.TB, dataDir string) *exec.Cmd {
	t.Helper()
	path := filepath.Join(dataDir, "ibdata1")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), holdEnv+"="+path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { StopServer(cmd) })
	if n, _ := out.Read(make([]byte, 5)); n == 0 {
		t.Fatal("test server could not lock ibdata1")
	}
	return cmd
}

// StopServer ends a process started by StartServer.
func StopServer(cmd *exec.Cmd) {
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
}
