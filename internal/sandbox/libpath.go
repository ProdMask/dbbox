package sandbox

import (
	"os"
	"path/filepath"
	"runtime"
)

// CompatLibDir is the folder inside a downloaded engine that holds links to
// system libraries which this Linux distribution ships under another name.
const CompatLibDir = "lib/dbbox"

// LibraryPathEnv returns the LD_LIBRARY_PATH entry that a program of an engine
// (<engine>/bin/<program>) needs to find the links in CompatLibDir, or nil.
func LibraryPathEnv(program string) []string {
	if runtime.GOOS != "linux" {
		return nil
	}
	dir := filepath.Join(filepath.Dir(filepath.Dir(program)), filepath.FromSlash(CompatLibDir))
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return nil
	}
	if old := os.Getenv("LD_LIBRARY_PATH"); old != "" {
		dir += ":" + old
	}
	return []string{"LD_LIBRARY_PATH=" + dir}
}
