package sandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestEnsureOwnerOnlyDirAndEnforceOwnerOnlyFile(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "nested", "inst")

	if err := EnsureOwnerOnlyDir(dir); err != nil {
		t.Fatalf("EnsureOwnerOnlyDir(%q) failed: %v", dir, err)
	}
	if err := VerifyNoSymlinkDir(dir); err != nil {
		t.Fatalf("VerifyNoSymlinkDir(%q) failed: %v", dir, err)
	}

	secretFile := filepath.Join(dir, "credentials.json")
	if err := os.WriteFile(secretFile, []byte(`{"secret":"ok"}`), 0o644); err != nil {
		t.Fatalf("write secret file: %v", err)
	}
	if err := EnforceOwnerOnlyFile(secretFile); err != nil {
		t.Fatalf("EnforceOwnerOnlyFile(%q) failed: %v", secretFile, err)
	}

	if runtime.GOOS == "windows" {
		assertWindowsProtectedOwnerDACL(t, dir)
		assertWindowsProtectedOwnerDACL(t, secretFile)
	} else {
		di, err := os.Lstat(dir)
		if err != nil {
			t.Fatalf("lstat dir: %v", err)
		}
		if di.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode = %04o, want 0700", di.Mode().Perm())
		}
		fi, err := os.Lstat(secretFile)
		if err != nil {
			t.Fatalf("lstat file: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("file mode = %04o, want 0600", fi.Mode().Perm())
		}
	}
}

func assertWindowsProtectedOwnerDACL(t *testing.T, path string) {
	t.Helper()
	protected, sids, userSID, err := inspectFileDACL(path)
	if err != nil {
		t.Fatalf("inspectFileDACL(%q) failed: %v", path, err)
	}
	if !protected {
		t.Fatalf("expected SE_DACL_PROTECTED on %q", path)
	}
	const (
		sidSystem        = "S-1-5-18"
		sidUsers         = "S-1-5-32-545"
		sidEveryone      = "S-1-1-0"
		sidAuthUsers     = "S-1-5-11"
		sidAdminBuiltin  = "S-1-5-32-544"
	)
	for _, forbidden := range []string{sidUsers, sidEveryone, sidAuthUsers, sidAdminBuiltin} {
		if slices.Contains(sids, forbidden) {
			t.Fatalf("forbidden SID %s found in DACL of %q: %v", forbidden, path, sids)
		}
	}
	if !slices.Contains(sids, userSID) {
		t.Fatalf("current user SID %s missing from DACL of %q: %v", userSID, path, sids)
	}
	if !slices.Contains(sids, sidSystem) {
		t.Fatalf("SYSTEM SID %s missing from DACL of %q: %v", sidSystem, path, sids)
	}
}

func TestVerifyNoSymlinkDirRejections(t *testing.T) {
	root := t.TempDir()

	// Regular file must be rejected.
	regFile := filepath.Join(root, "plain.txt")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyNoSymlinkDir(regFile); err == nil {
		t.Fatal("VerifyNoSymlinkDir should reject a regular file")
	}

	// EnforceOwnerOnlyFile must reject directories.
	if err := EnforceOwnerOnlyFile(root); err == nil {
		t.Fatal("EnforceOwnerOnlyFile should reject a directory")
	}

	// Missing directory must fail.
	if err := VerifyNoSymlinkDir(filepath.Join(root, "does-not-exist")); err == nil {
		t.Fatal("VerifyNoSymlinkDir should fail for missing directory")
	}

	// Symlink directory must be rejected (best-effort on Windows if unprivileged symlink creation is disabled).
	realDir := filepath.Join(root, "real")
	if err := EnsureOwnerOnlyDir(realDir); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(root, "link")
	if err := os.Symlink(realDir, linkDir); err == nil {
		if err := VerifyNoSymlinkDir(linkDir); err == nil {
			t.Fatal("VerifyNoSymlinkDir should reject a symlink")
		}
		if err := EnsureOwnerOnlyDir(linkDir); err == nil {
			t.Fatal("EnsureOwnerOnlyDir should reject an existing symlink")
		}
	} else if runtime.GOOS != "windows" {
		t.Fatalf("create symlink on Unix: %v", err)
	}

	// Windows NTFS directory junction (works unprivileged via mklink /J) must be rejected everywhere.
	if runtime.GOOS == "windows" {
		targetDir := filepath.Join(root, "junction-target")
		if err := os.Mkdir(targetDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := grantWorldAccessForTest(targetDir); err != nil {
			t.Fatalf("grantWorldAccessForTest on junction target: %v", err)
		}
		junctionDir := filepath.Join(root, "junction-link")
		out, err := exec.Command("cmd", "/c", "mklink", "/J", junctionDir, targetDir).CombinedOutput()
		if err != nil {
			t.Fatalf("create NTFS junction via mklink /J: %v (%s)", err, string(out))
		}
		defer func() { _ = os.Remove(junctionDir) }()

		if err := VerifyNoSymlinkDir(junctionDir); err == nil {
			t.Fatal("VerifyNoSymlinkDir must reject NTFS directory junction")
		}
		if err := EnsureOwnerOnlyDir(junctionDir); err == nil {
			t.Fatal("EnsureOwnerOnlyDir must reject NTFS directory junction")
		}
		if err := EnforceOwnerOnlyFile(junctionDir); err == nil {
			t.Fatal("EnforceOwnerOnlyFile must reject NTFS directory junction")
		}
		// Ensure EnsureOwnerOnlyDir did not follow the junction and mutate targetDir's DACL.
		if err := VerifyNoSymlinkDir(targetDir); err == nil {
			t.Fatal("junction target DACL was unexpectedly altered through junction")
		}
	}

	// Permissive permissions must be rejected.
	if runtime.GOOS == "windows" {
		permDir := filepath.Join(root, "world-readable")
		if err := os.Mkdir(permDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := grantWorldAccessForTest(permDir); err != nil {
			t.Fatalf("grantWorldAccessForTest: %v", err)
		}
		if err := VerifyNoSymlinkDir(permDir); err == nil {
			t.Fatal("VerifyNoSymlinkDir should reject directory granting Everyone (S-1-1-0) access")
		}
		// EnsureOwnerOnlyDir should tighten and block inherited/world ACEs.
		if err := EnsureOwnerOnlyDir(permDir); err != nil {
			t.Fatalf("EnsureOwnerOnlyDir tighten failed: %v", err)
		}
		assertWindowsProtectedOwnerDACL(t, permDir)
		if err := VerifyNoSymlinkDir(permDir); err != nil {
			t.Fatalf("VerifyNoSymlinkDir after EnsureOwnerOnlyDir failed: %v", err)
		}
	} else {
		permDir := filepath.Join(root, "too-open")
		if err := os.Mkdir(permDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(permDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := VerifyNoSymlinkDir(permDir); err == nil {
			t.Fatal("VerifyNoSymlinkDir should reject 0755 directory")
		}
	}
}
