//go:build windows

package supervisor

// closeInheritedFiles has nothing to do: Go passes only the handles it names.
func closeInheritedFiles() {}

// surviveBrokenPipe has nothing to do: Windows has no such signal.
func surviveBrokenPipe() {}
