package flock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTryAcquireContentionAndRelease(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "sub", "instance.lock")

	first, ok, err := TryAcquire(lockPath)
	if err != nil {
		t.Fatalf("first TryAcquire failed: %v", err)
	}
	if !ok || first == nil {
		t.Fatalf("expected first TryAcquire to succeed")
	}

	// Second acquisition while held must report contention cleanly without error.
	second, ok, err := TryAcquire(lockPath)
	if err != nil {
		t.Fatalf("contended TryAcquire returned unexpected error: %v", err)
	}
	if ok || second != nil {
		_ = second.Release()
		t.Fatalf("expected contended TryAcquire to return (nil, false, nil)")
	}

	if err := first.Release(); err != nil {
		t.Fatalf("first Release failed: %v", err)
	}
	// Release must be idempotent.
	if err := first.Release(); err != nil {
		t.Fatalf("second Release failed: %v", err)
	}

	// Re-acquiring after release must succeed cleanly.
	third, ok, err := TryAcquire(lockPath)
	if err != nil {
		t.Fatalf("re-acquire TryAcquire failed: %v", err)
	}
	if !ok || third == nil {
		t.Fatalf("expected TryAcquire after Release to succeed")
	}
	if err := third.Release(); err != nil {
		t.Fatalf("third Release failed: %v", err)
	}
}

func TestAcquireContextTimeout(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "global.lock")

	holder, ok, err := TryAcquire(lockPath)
	if err != nil || !ok {
		t.Fatalf("holder TryAcquire failed: ok=%v err=%v", ok, err)
	}
	defer func() { _ = holder.Release() }()

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()

	start := time.Now()
	got, err := Acquire(ctx, lockPath)
	elapsed := time.Since(start)
	if got != nil {
		_ = got.Release()
		t.Fatalf("expected nil lock on timeout")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if elapsed < 50*time.Millisecond {
		t.Fatalf("Acquire returned too early (%v); expected blocking wait", elapsed)
	}
}

func TestAcquireUnblocksAfterRelease(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "wait.lock")

	holder, ok, err := TryAcquire(lockPath)
	if err != nil || !ok {
		t.Fatalf("holder TryAcquire failed: ok=%v err=%v", ok, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		l, err := Acquire(ctx, lockPath)
		if err != nil {
			done <- err
			return
		}
		done <- l.Release()
	}()

	time.Sleep(45 * time.Millisecond)
	if err := holder.Release(); err != nil {
		t.Fatalf("holder Release failed: %v", err)
	}

	if err := <-done; err != nil {
		t.Fatalf("waiting Acquire failed after release: %v", err)
	}
}

func TestWriteHolderInfoConcurrentReadWhileLocked(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "holder.lock")

	lock, ok, err := TryAcquire(lockPath)
	if err != nil || !ok {
		t.Fatalf("TryAcquire failed: ok=%v err=%v", ok, err)
	}
	defer func() { _ = lock.Release() }()

	pid := os.Getpid()
	if err := lock.WriteHolderInfo(pid); err != nil {
		t.Fatalf("WriteHolderInfo(%d) failed: %v", pid, err)
	}

	// Reading offset 0 while the lock is held at offset 4096 must succeed
	// without ERROR_LOCK_VIOLATION on Windows and return the exact PID.
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("concurrent ReadFile while locked failed: %v", err)
	}
	want := fmt.Sprintf("%d", pid)
	if got := strings.TrimSpace(string(raw)); got != want {
		t.Fatalf("holder info = %q, want %q", got, want)
	}

	// Overwriting with a shorter PID must truncate cleanly with no stale bytes.
	if err := lock.WriteHolderInfo(42); err != nil {
		t.Fatalf("WriteHolderInfo(42) failed: %v", err)
	}
	raw, err = os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("second concurrent ReadFile failed: %v", err)
	}
	if got := strings.TrimSpace(string(raw)); got != "42" {
		t.Fatalf("truncated holder info = %q, want %q", got, "42")
	}

	if err := lock.Release(); err != nil {
		t.Fatalf("Release failed: %v", err)
	}
	if err := lock.WriteHolderInfo(99); err == nil {
		t.Fatalf("expected WriteHolderInfo after Release to fail")
	}
}
