package supervisor

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// isTemporaryProgram reports whether somebody is going to delete the program exe soon:
// "go test" and "go run" build it in a folder below temp, or below GOTMPDIR, where its
// name begins with "go-build".
func isTemporaryProgram(exe, temp string) bool {
	dir, temp := filepath.Dir(exe), filepath.Clean(temp)
	for {
		if dir == temp || (runtime.GOOS == "windows" && strings.EqualFold(dir, temp)) || strings.HasPrefix(filepath.Base(dir), "go-build") {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// link is replaced in tests.
var link = os.Link

// ownProgram gives the program exe a second name in the folder of a sandbox and
// returns it. Windows deletes a program file that runs only when it has another name.
// It is a copy when the folder is on another drive, and exe itself when that fails,
// too. The caller holds the global lock: another command may do the same.
func ownProgram(exe, instDir string) string {
	src, err := os.Stat(exe)
	if err != nil {
		return exe
	}
	own := filepath.Join(instDir, filepath.Base(exe))
	if have, err := os.Stat(own); err == nil && (os.SameFile(src, have) || have.Size() == src.Size() && have.ModTime().Equal(src.ModTime())) {
		return own
	}
	free := ""
	for n := range 10 { // programs from before that have ended by now
		if old := fmt.Sprintf("%s.old%d", own, n); deleteIdle(old) && free == "" {
			free = old
		}
	}
	if !deleteIdle(own) {
		_ = os.Rename(own, free)
	}
	if link(exe, own) != nil && copyProgram(exe, own, src.ModTime()) != nil {
		return exe
	}
	return own
}

// deleteIdle deletes the file path unless it is a program that runs, and reports whether
// the name is free. Windows deletes one of several names of a running program, too. The
// name that is left may be the one that "go test" wants to delete, and then it can't.
func deleteIdle(path string) bool {
	f, err := os.OpenFile(path, os.O_WRONLY, 0) // fails for a program that runs
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	_ = f.Close()
	return os.Remove(path) == nil
}

func copyProgram(from, to string, modTime time.Time) error {
	src, err := os.Open(from)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	dst, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chtimes(to, modTime, modTime)
	}
	if err != nil {
		_ = os.Remove(to)
	}
	return err
}
