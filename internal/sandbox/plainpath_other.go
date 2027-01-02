//go:build !windows

package sandbox

// PlainPath returns path. Only on Windows MySQL needs another form of it.
func PlainPath(path string) (string, error) { return path, nil }

// CheckPlainPath accepts every folder. Only on Windows MySQL is choosy.
func CheckPlainPath(string) error { return nil }
