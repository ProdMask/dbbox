package sandbox

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAtomicWriteFileCreateAndReplace(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "state.json")

	first := []byte(`{"version":1}` + "\n")
	if err := AtomicWriteFile(target, first, 0o600); err != nil {
		t.Fatalf("AtomicWriteFile initial write failed: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if !bytes.Equal(got, first) {
		t.Fatalf("got %q, want %q", got, first)
	}

	second := []byte(`{"version":2,"updated":true}` + "\n")
	if err := AtomicWriteFile(target, second, 0o600); err != nil {
		t.Fatalf("AtomicWriteFile replace failed: %v", err)
	}
	got, err = os.ReadFile(target)
	if err != nil {
		t.Fatalf("read replaced target: %v", err)
	}
	if !bytes.Equal(got, second) {
		t.Fatalf("got %q, want %q", got, second)
	}

	// Ensure no leftover .tmp-* files remain.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("leftover temp file found: %s", e.Name())
		}
	}
}

func TestAtomicWriteOwnerFilePermissions(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "ctrl.token")
	secret := []byte("0123456789abcdef0123456789abcdef\n")

	if err := AtomicWriteOwnerFile(target, secret); err != nil {
		t.Fatalf("AtomicWriteOwnerFile failed: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read owner file: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("got %q, want %q", got, secret)
	}

	if runtime.GOOS == "windows" {
		assertWindowsProtectedOwnerDACL(t, target)
	} else {
		fi, err := os.Lstat(target)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %04o, want 0600", fi.Mode().Perm())
		}
	}

	// Verify createOwnerOnlyTempFile enforces owner-only permissions BEFORE any bytes are written.
	emptySecretPath := filepath.Join(dir, "prewrite.tmp")
	f, err := createOwnerOnlyTempFile(emptySecretPath)
	if err != nil {
		t.Fatalf("createOwnerOnlyTempFile failed: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close empty owner-only temp file: %v", err)
	}
	fi, err := os.Lstat(emptySecretPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != 0 {
		t.Fatalf("expected 0-byte temp file before write, got %d bytes", fi.Size())
	}
	if runtime.GOOS == "windows" {
		assertWindowsProtectedOwnerDACL(t, emptySecretPath)
	} else if fi.Mode().Perm() != 0o600 {
		t.Fatalf("empty temp file mode = %04o, want 0600", fi.Mode().Perm())
	}
}

func TestAtomicWriteCleansTempOnRenameError(t *testing.T) {
	dir := t.TempDir()
	// Attempting to atomically rename a file over an existing non-empty directory fails.
	blocker := filepath.Join(dir, "existing-dir")
	if err := os.MkdirAll(filepath.Join(blocker, "child"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := AtomicWriteFile(blocker, []byte("data"), 0o600); err == nil {
		t.Fatal("expected AtomicWriteFile over directory to fail")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temp file not cleaned up on failure: %s", e.Name())
		}
	}
}

func TestRetryTransientBehavior(t *testing.T) {
	// Succeeds after transient failures.
	attempts := 0
	transientErr := winErrSharingViolation
	err := retryTransient(5*time.Millisecond, 200*time.Millisecond, func(e error) bool {
		return isTransientWinErrno(e, false)
	}, func() error {
		attempts++
		if attempts < 3 {
			return transientErr
		}
		return nil
	})
	if err != nil {
		t.Fatalf("expected eventual success, got %v", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}

	// Non-transient error fails immediately on first try.
	attempts = 0
	permanentErr := errors.New("permanent failure")
	err = retryTransient(5*time.Millisecond, 200*time.Millisecond, func(e error) bool {
		return isTransientWinErrno(e, false)
	}, func() error {
		attempts++
		return permanentErr
	})
	if !errors.Is(err, permanentErr) {
		t.Fatalf("got %v, want %v", err, permanentErr)
	}
	if attempts != 1 {
		t.Fatalf("non-transient error should not retry; attempts = %d", attempts)
	}

	// Persistent transient error returns last error after maxElapsed.
	attempts = 0
	err = retryTransient(5*time.Millisecond, 35*time.Millisecond, func(e error) bool {
		return isTransientWinErrno(e, false)
	}, func() error {
		attempts++
		return winErrAccessDenied
	})
	if !errors.Is(err, winErrAccessDenied) {
		t.Fatalf("got %v, want ERROR_ACCESS_DENIED", err)
	}
	if attempts < 2 {
		t.Fatalf("expected multiple attempts before timeout, got %d", attempts)
	}
}

func TestIsTransientWinErrno(t *testing.T) {
	if !isTransientWinErrno(winErrSharingViolation, false) {
		t.Error("expected ERROR_SHARING_VIOLATION to be retryable")
	}
	if !isTransientWinErrno(winErrAccessDenied, false) {
		t.Error("expected ERROR_ACCESS_DENIED to be retryable")
	}
	if !isTransientWinErrno(winErrLockViolation, false) {
		t.Error("expected ERROR_LOCK_VIOLATION to be retryable")
	}
	if isTransientWinErrno(winErrDirNotEmpty, false) {
		t.Error("ERROR_DIR_NOT_EMPTY should not retry for file rename/remove")
	}
	if !isTransientWinErrno(winErrDirNotEmpty, true) {
		t.Error("ERROR_DIR_NOT_EMPTY should retry for RemoveAll")
	}
	if isTransientWinErrno(syscall.Errno(2), true) { // ERROR_FILE_NOT_FOUND
		t.Error("ERROR_FILE_NOT_FOUND must not be retryable")
	}
}

func TestRenameAndRemoveWithRetry(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.txt")
	dst := filepath.Join(dir, "b.txt")
	if err := os.WriteFile(src, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := RenameWithRetry(src, dst); err != nil {
		t.Fatalf("RenameWithRetry failed: %v", err)
	}
	if _, err := os.Stat(src); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected src removed, stat err = %v", err)
	}
	if err := RemoveWithRetry(dst); err != nil {
		t.Fatalf("RemoveWithRetry failed: %v", err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected dst removed, stat err = %v", err)
	}

	tree := filepath.Join(dir, "tree", "sub")
	if err := os.MkdirAll(tree, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "f.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveAllWithRetry(filepath.Join(dir, "tree")); err != nil {
		t.Fatalf("RemoveAllWithRetry failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tree")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected tree removed, stat err = %v", err)
	}
}
