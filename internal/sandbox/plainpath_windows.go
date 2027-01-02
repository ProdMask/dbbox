package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// shortPathName is replaced in tests.
var shortPathName = func(path string) (string, error) {
	long, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetShortPathName(long, &buf[0], uint32(len(buf)))
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n)
	}
}

// PlainPath returns path in a form that the programs of MySQL can open. They read
// their arguments in the ANSI code page, so a folder with other letters than
// ASCII gets its 8.3 short name. The last such folder must exist.
func PlainPath(path string) (string, error) {
	letters, rest := splitAfterOtherLetters(path)
	if letters == "" {
		return path, nil
	}
	short, err := shortPathName(letters)
	if err == nil && !hasOtherLetters(short) {
		return short + rest, nil
	}
	return "", NewExitErrorWithHint(
		ExitRuntime,
		fmt.Sprintf("MySQL can't open %q: the name has letters that it doesn't know, and Windows keeps no short name for it", path),
		`set DBBOX_HOME to a folder with plain letters, for example C:\dbbox`,
		err,
	)
}

// CheckPlainPath reports whether PlainPath will work for dir and what comes to
// lie in it. It leaves nothing behind when dir doesn't exist yet.
func CheckPlainPath(dir string) error {
	letters, _ := splitAfterOtherLetters(dir)
	if letters == "" {
		return nil
	}
	if _, err := os.Stat(letters); err == nil {
		_, err := PlainPath(letters)
		return err
	}
	parent := filepath.Dir(letters)
	for {
		if _, err := os.Stat(parent); err == nil {
			break
		}
		next := filepath.Dir(parent)
		if next == parent {
			return nil // Creating dir will fail with a better message.
		}
		parent = next
	}
	probe, err := os.MkdirTemp(parent, "dbbox-ä-")
	if err != nil {
		return nil // Likewise.
	}
	defer func() { _ = os.Remove(probe) }()
	_, err = PlainPath(probe)
	return err
}

// splitAfterOtherLetters splits path behind its last folder with a letter that is
// not ASCII. The first part is empty if there is none.
func splitAfterOtherLetters(path string) (letters, rest string) {
	last := strings.LastIndexFunc(path, func(r rune) bool { return r > 0x7f })
	if last < 0 {
		return "", path
	}
	if sep := strings.IndexAny(path[last:], `\/`); sep >= 0 {
		return path[:last+sep], path[last+sep:]
	}
	return path, ""
}

func hasOtherLetters(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r > 0x7f })
}
