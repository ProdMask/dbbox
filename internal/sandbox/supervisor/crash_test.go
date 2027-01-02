package supervisor

import (
	"os"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// After a restart of the computer everybody sees this text. Names in the log can come
// from a dump.
func TestCrashSummaryIsTheLastErrorLine(t *testing.T) {
	const ready = "2026-12-27T10:00:00Z 0 [System] [MY-010931] [Server] mysqld: ready for connections. Version: '8.4.13'\n"
	note := strings.Repeat("2026-12-27T10:00:01Z 0 [Note] nothing special\n", 100)
	for name, tc := range map[string]struct{ log, want string }{
		"no log":              {"", ""},
		"killed without word": {ready + note, ""},
		"an error": {
			ready + "1 [ERROR] first\n2 [ERROR] [MY-012345] last\n" + "3 [Note] later\n",
			"2 [ERROR] [MY-012345] last",
		},
		"only an older one":   {"1 [ERROR] in the start before\n" + ready + note, ""},
		"no ready line":       {note + "1 [ERROR] x\n", "1 [ERROR] x"},
		"control characters":  {ready + "1 [ERROR] event \x1b[2J\x07\u009b31m`a\tb`\r\n", "1 [ERROR] event  [2J  31m`a b`"},
		"not valid UTF-8":     {ready + "1 [ERROR] a\xff\xfeb\n", "1 [ERROR] a b"},
		"a very long line":    {ready + "1 [ERROR] " + strings.Repeat("é", 2000) + "\n", "1 [ERROR] " + strings.Repeat("é", 290) + "..."},
		"the end is cut off":  {ready + "1 [ERROR] torn", "1 [ERROR] torn"},
		"error in lower case": {ready + "1 [Warning] no error here\n", ""},
	} {
		fix := newTestFixture(t)
		inst := fix.createInstance(t, "shop", nil)
		mgr := fix.newManager()
		if tc.log != "" {
			if err := os.WriteFile(fix.layout.ErrorLogPath(inst.ID), []byte(tc.log), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// The computer went down: nobody could write anything.
		path := fix.layout.RuntimeJSONPath(inst.ID)
		if err := sandbox.WriteRuntimeState(path, sandbox.RuntimeState{State: sandbox.StateRunning, DBPID: os.Getpid(), DBStartID: "gone"}); err != nil {
			t.Fatal(err)
		}
		if rt := wantState(t, mgr, inst, sandbox.StateCrashed); rt.LastCrashSummary != tc.want {
			t.Errorf("%s: summary %q, want %q", name, rt.LastCrashSummary, tc.want)
		}
		// Its supervisor saw it die.
		if err := mgr.writeCrashedRuntime(inst.ID, sandbox.RuntimeState{}); err != nil {
			t.Fatal(err)
		}
		if rt := wantState(t, mgr, inst, sandbox.StateCrashed); rt.LastCrashSummary != tc.want {
			t.Errorf("%s: stored summary %q, want %q", name, rt.LastCrashSummary, tc.want)
		}
	}
}
