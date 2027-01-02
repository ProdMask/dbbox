package supervisor

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestTemporaryPrograms(t *testing.T) {
	temp := filepath.Join(t.TempDir(), "Temp")
	elsewhere := t.TempDir()
	for path, want := range map[string]bool{
		filepath.Join(temp, "go-build1", "b001", "shop.test.exe"):      true,
		filepath.Join(temp, "unpacked", "app.exe"):                     true,
		filepath.Join(elsewhere, "go-build12", "b001", "exe", "a.exe"): true, // GOTMPDIR
		filepath.Join(elsewhere, "app.exe"):                            false,
		filepath.Join(temp+"orary", "app.exe"):                         false,
		filepath.Join(elsewhere, "my-go-build", "app.exe"):             false,
		filepath.Join(elsewhere, "go-build.exe"):                       false,
	} {
		if got := isTemporaryProgram(path, temp); got != want {
			t.Errorf("isTemporaryProgram(%s) = %t, want %t", path, got, want)
		}
	}
	if runtime.GOOS == "windows" && !isTemporaryProgram(`c:\TEMP\x\App.exe`, `C:\Temp`) {
		t.Error("upper and lower case are not the same")
	}
}

func TestOwnProgram(t *testing.T) {
	write := func(path, text string) string {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	read := func(path string) string { b, _ := os.ReadFile(path); return string(b) }
	dir, inst := t.TempDir(), t.TempDir()
	exe := write(filepath.Join(dir, "app.exe"), "one")

	for range 2 { // the second time it is there already
		own := ownProgram(exe, inst)
		if own != filepath.Join(inst, "app.exe") || read(own) != "one" {
			t.Errorf("got %s with %q", own, read(own))
		}
	}
	other := write(filepath.Join(t.TempDir(), "app.exe"), "two") // of the same size
	if err := os.Chtimes(other, time.Time{}, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if own := ownProgram(other, inst); read(own) != "two" {
		t.Errorf("another program: %q", read(own))
	}
	long := write(exe, string(bytes.Repeat([]byte("x"), 1<<20)))
	own := ownProgram(long, inst)
	if read(own) != read(long) {
		t.Errorf("the copy has %d bytes", len(read(own)))
	}
	before, _ := os.Stat(own)
	if program, _ := os.Stat(long); os.SameFile(before, program) {
		t.Error("it is the same file under another name")
	}
	if again := ownProgram(long, inst); again != own {
		t.Errorf("the second time: %s", again)
	}
	if after, _ := os.Stat(own); !os.SameFile(before, after) || !after.ModTime().Equal(before.ModTime()) {
		t.Error("the same program was copied again")
	}
	if left, _ := os.ReadDir(inst); len(left) != 1 {
		t.Errorf("left in the folder: %v", left)
	}

	gone := filepath.Join(inst, "gone")
	if got := ownProgram(exe, gone); got != exe {
		t.Errorf("for a sandbox that was removed: %s", got)
	}
	if _, err := os.Stat(gone); err == nil {
		t.Error("the folder is back")
	}
}
