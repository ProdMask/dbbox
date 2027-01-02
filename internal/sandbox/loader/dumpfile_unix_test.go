//go:build unix

package loader

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// "--from <(zcat x.gz)" and "--from /dev/stdin" name a pipe. What is read from it
// before the load is lost.
func TestInspectDoesNotReadFromAPipe(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "dump")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(pipe, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const text = "SELECT 1;\n"
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if _, err := New(nil).Inspect(context.Background(), pipe, sandbox.GateOptions{}); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(text))
	if err := f.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(f, got); err != nil || string(got) != text {
		t.Errorf("left in the pipe: %q, %v", got, err)
	}
}
