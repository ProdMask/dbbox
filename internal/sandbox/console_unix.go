//go:build unix

package sandbox

import "os/exec"

// HideConsole does something on Windows only.
func HideConsole(*exec.Cmd) {}
