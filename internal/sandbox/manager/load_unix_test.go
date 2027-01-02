//go:build unix

package manager

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Opening a pipe lets its writer start, and closing it ends the writer.
func TestUp_DumpFromANamedPipe(t *testing.T) {
	t.Setenv(fakeClientHelperEnv, "ok")
	h := newTestHarness(t, nil)
	pipe := filepath.Join(h.rootDir, "dump")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(pipe, os.O_WRONLY, 0)
		if err == nil {
			_, err = io.WriteString(f, strings.Repeat("INSERT INTO t VALUES (1);\n", 50_000))
			_ = f.Close()
		}
		written <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := h.mgr.Up(ctx, UpOptions{Name: "piped", FromDump: pipe}); err != nil {
		t.Errorf("up: %v", err)
	}
	select {
	case err := <-written:
		if err != nil {
			t.Errorf("the program that writes into the pipe: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Error("nobody read from the pipe")
	}

	// Ctrl+C also ends the wait for a program that never opens the pipe.
	ctx, cancel = context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := h.mgr.Up(ctx, UpOptions{Name: "nobody", FromDump: pipe}); err == nil || time.Since(start) > 15*time.Second {
		t.Errorf("up with a pipe that nobody writes to: %v after %v", err, time.Since(start))
	}
}
