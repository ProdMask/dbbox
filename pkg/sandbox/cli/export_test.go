package cli

import "os/exec"

// Test-only exports allowing external cli_test cases to exercise internal
// helpers directly without expanding the package's production API.
func ChildExitCodeForTest(ee *exec.ExitError) int {
	return childExitCode(ee)
}

func ParseHiddenLoopArgsForTest(cmdName string, args []string) (string, int, error) {
	return parseHiddenLoopArgs(cmdName, args)
}

func WriteRunStatusFileForTest(path string) error {
	return writeRunStatusFile(path, runStatusPayload{
		SandboxExit: 0,
		CmdStarted:  true,
		CmdExit:     0,
	})
}
