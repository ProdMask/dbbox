package loader

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestSanitizeErrorMessage_NamesStayValuesGo(t *testing.T) {
	for in, want := range map[string]string{
		// Names only.
		"ERROR 1273 (HY000) at line 5: Unknown collation: 'utf8mb4_0900_ai_ci'":                            "",
		"ERROR 1050 (42S01) at line 2: Table 'orders' already exists":                                      "",
		"ERROR 1231 (42000) at line 9: Variable 'sql_mode' can't be set to the value of 'NO_SUCH'":         "",
		"ERROR 1142 (42000) at line 7: CREATE command denied to user 'dbbox_rw'@'localhost' for table 'a'": "",
		"ERROR 2003 (HY000): Can't connect to MySQL server on '127.0.0.1:3306' (10061)":                    "",
		"ERROR 1406 (22001) at line 3: Data too long for column 'v' at row 1":                              "",
		// Values.
		"ERROR 1062 (23000) at line 42: Duplicate entry 'Conan O'Brien, 1 Main St' for key 'users.name'":                                                                                                              "ERROR 1062 (23000) at line 42: Duplicate entry '<redacted>' for key 'users.name'",
		"ERROR 1062 (23000) at line 42: Duplicate entry 'x' for key 'y' for key 'users.name'":                                                                                                                         "ERROR 1062 (23000) at line 42: Duplicate entry '<redacted>' for key 'users.name'",
		"ERROR 1062 (23000) at line 42: Duplicate entry 'Conan O'Brien\n1 Main St' for key 'users.name'":                                                                                                              "ERROR 1062 (23000) at line 42: Duplicate entry '<redacted>'",
		"ERROR 1366 (22007) at line 1: Incorrect integer value: '0161 555' for column `app`.`t`.`i` at row 1":                                                                                                         "ERROR 1366 (22007) at line 1: Incorrect integer value: '<redacted>' for column `app`.`t`.`i` at row 1",
		"ERROR 1292 (22007) at line 1: Incorrect datetime value: '1970-13-01' for column 'born' at row 1":                                                                                                             "ERROR 1292 (22007) at line 1: Incorrect datetime value: '<redacted>' for column 'born' at row 1",
		"ERROR 1292 (22007) at line 1: Truncated incorrect DOUBLE value: 'john'":                                                                                                                                      "ERROR 1292 (22007) at line 1: Truncated incorrect DOUBLE value: '<redacted>'",
		"ERROR 1064 (42000) at line 15: check the manual for the right syntax to use near ''alice', 4111)' at line 1":                                                                                                 "ERROR 1064 (42000) at line 15: check the manual for the right syntax to use near '<redacted>' at line 1",
		"ERROR 1644 (45000) at line 3: login of john@example.com failed":                                                                                                                                              "ERROR 1644 (45000) at line 3: <text of a SIGNAL statement redacted>",
		"ERROR 9999 (HY000) at line 3: Something new about \"john\"":                                                                                                                                                  "ERROR 9999 (HY000) at line 3: Something new about '<redacted>'",
		"--------------\nINSERT INTO logs VALUES (1,'first line\nERROR: login of john@example.com with card 4111 failed\nlast line')\n--------------\n\nERROR 1146 (42S02) at line 1: Table 'app.logs' doesn't exist": "ERROR 1146 (42S02) at line 1: Table 'app.logs' doesn't exist",
		"mysql: [Warning] Using a password.\nmysql: [ERROR] unknown option '--x'.":                                                                                                                                    "mysql: [ERROR] unknown option '<redacted>'",
		"ERROR 1050 (42S01) at line 2: Table '\x1b[2Jorders\x07' already exists":                                                                                                                                      "ERROR 1050 (42S01) at line 2: Table '?[2Jorders?' already exists",
	} {
		if want == "" {
			want = in
		}
		if got := SanitizeErrorMessage(in + "\n"); got != want {
			t.Errorf("SanitizeErrorMessage(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestSanitizeErrorMessage_ApostropheInTheWordsOfTheServer(t *testing.T) {
	for _, msg := range []string{
		"ERROR 1136 (21S01) at line 5: Column count doesn't match value count at row 1",
		"ERROR 1093 (HY000) at line 5: You can't specify target table 't' for update in FROM clause",
		"ERROR 1100 (HY000) at line 5: Table 'orders' was not locked with LOCK TABLES",
		"ERROR 1128 (HY000) at line 5: Function 'f' is not defined",
		"ERROR 1137 (HY000) at line 5: Can't reopen table: 't'",
		"ERROR 1153 (08S01) at line 5: Got a packet bigger than 'max_allowed_packet' bytes",
		"ERROR 1294 (HY000) at line 5: Invalid ON UPDATE clause for 'd' column",
		"ERROR 1524 (HY000) at line 5: Plugin 'mysql_native_password' is not loaded",
		"ERROR 1553 (HY000) at line 5: Cannot drop index 'i': needed in a foreign key constraint",
		"ERROR 1630 (42000) at line 5: FUNCTION app.f does not exist. Check the 'Function Name Parsing and Resolution' section in the Reference Manual",
	} {
		if got := SanitizeErrorMessage(msg + "\n"); got != msg {
			t.Errorf("got  %q\nwant %q", got, msg)
		}
	}
}

func TestExecuteClientLoad_HintNamesTheDatabaseOfTheDump(t *testing.T) {
	const denied = "ERROR 1142 (42000) at line 4: CREATE command denied to user 'dbbox_rw'@'localhost' for table 'orders'"
	for _, tc := range []struct{ name, dump, stderr, want string }{
		{"denied", mysqldumpHeader + "CREATE TABLE shop.orders (i int);\n" + dumpCompleted, denied, "--db shop"},
		{"other_name", "USE `my-shop`;\nCREATE TABLE `my-shop`.orders (i int);\n", denied, "my-shop"},
		{"table_of_that_database", mysqldumpHeader, "ERROR 1146 (42S02) at line 4: Table 'shop.orders' doesn't exist", "--db shop"},
		{"table_of_the_sandbox", mysqldumpHeader, "ERROR 1146 (42S02) at line 4: Table 'app.orders' doesn't exist", ""},
		{"same_name", strings.ReplaceAll(mysqldumpHeader, "shop", "app"), denied, ""},
		{"no_name", "CREATE TABLE orders (i int);\n", denied, ""},
		{"other_error", mysqldumpHeader, "ERROR 1050 (42S01) at line 4: Table 'orders' already exists", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(helperEnvKey, "1")
			t.Setenv(helperModeKey, "stderr")
			t.Setenv("DBBOX_LOADER_MOCK_STDERR", tc.stderr)
			dir := t.TempDir()
			_, err := ExecuteClientLoad(context.Background(), ClientLoadRequest{
				ClientBinary: mockBinaryPath(t), EngineFamily: "mysql", Port: 23102, User: "dbbox_rw", Password: "x",
				Database: "app", TmpDir: filepath.Join(dir, "tmp"), DumpPath: "-",
				Stdin: strings.NewReader(tc.dump), SanitizeOptions: DefaultSanitizeOptions("app"),
			})
			ee, ok := err.(*sandbox.ExitError)
			if !ok {
				t.Fatalf("want an ExitError, got %v", err)
			}
			if tc.want == "" && ee.Hint != "" || !strings.Contains(ee.Hint, tc.want) {
				t.Errorf("hint %q, want %q", ee.Hint, tc.want)
			}
		})
	}
}

// A pipe can be read only once: what the gate has read would be missing in the load.
func TestGateGetsNoPathOfAPipe(t *testing.T) {
	var asked []string
	l := &Loader{Gate: func(_ context.Context, path string, _ sandbox.GateOptions) (sandbox.GateResult, error) {
		asked = append(asked, path)
		return sandbox.GateResult{}, nil
	}}
	file := filepath.Join(t.TempDir(), "dump.sql")
	if err := os.WriteFile(file, []byte("SELECT 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{file, os.DevNull, "-"} {
		if _, err := l.Inspect(context.Background(), path, sandbox.GateOptions{}); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	if want := []string{file, "-", "-"}; !slices.Equal(asked, want) {
		t.Errorf("the gate was asked for %q, want %q", asked, want)
	}
}

func TestCommentThatIsNeverClosed(t *testing.T) {
	for in, want := range map[string]string{
		"SELECT 1;\n\n/* an open comment\nSELECT 2;\n":  "line 3",
		"SELECT 1 /* an open comment\n;\nSELECT 2;\n":   "line 1",
		"SELECT 1;\n/* closed */\n-- open /*\n# and /*": "",
	} {
		_, stats, err := runSanitize(t, in, SanitizeOptions{TargetDB: "app"})
		told := strings.Join(stats.Warnings, "\n")
		if err != nil || strings.Contains(told, "comment that begins in") != (want != "") || !strings.Contains(told, want) {
			t.Errorf("%q: warnings %q, %v", in, told, err)
		}
	}
}
