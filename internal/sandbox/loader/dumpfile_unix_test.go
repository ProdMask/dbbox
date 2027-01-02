//go:build unix

package loader

import (
	"context"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// "--from <(zcat x.gz)" and "--from /dev/stdin" name a pipe. What is read from it
// before the load is lost.
func TestInspectDoesNotReadFromAPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dump")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	// Without waiting: a read from an empty pipe fails at once.
	pipe, err := syscall.Open(path, syscall.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(pipe) }()
	const text = "SELECT 1;\n"
	if _, err := syscall.Write(pipe, []byte(text)); err != nil {
		t.Fatal(err)
	}
	if _, err := New(nil).Inspect(context.Background(), path, sandbox.GateOptions{}); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 2*len(text))
	if n, err := syscall.Read(pipe, got); err != nil || string(got[:n]) != text {
		t.Errorf("left in the pipe: %q, %v", got[:max(n, 0)], err)
	}
}
