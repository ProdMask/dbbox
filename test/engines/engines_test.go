//go:build engines

// Package engines runs the dbbox program against real MySQL and MariaDB
// servers. It downloads what is not cached yet, so it only runs when asked:
//
//	go test -tags engines -count=1 -v ./test/engines
//
// DBBOX_TEST_ENGINES limits the engines (comma separated), DBBOX_TEST_INSTALLED
// adds engines that are installed on this computer and have no archive.
// DBBOX_TEST_CACHE names a cache folder to keep downloads between runs,
// DBBOX_TEST_BIN a dbbox program to test instead of building one.
package engines

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Both tables have a collation that is not the default of any server. The dump does not
// name that of its database, so "find" only works when the database takes it over.
const dump = "/*!50503 SET NAMES utf8mb4 */;\n" +
	"DROP TABLE IF EXISTS `orders`;\n" +
	"CREATE TABLE `orders` (`id` int NOT NULL AUTO_INCREMENT, `note` text, PRIMARY KEY (`id`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;\n" +
	"INSERT INTO `orders` VALUES (1,'it\\'s \\\\! fine; system rm'),(2,'line\\nsource /etc/passwd'),(3,'Ελληνικά');\n" +
	"CREATE TABLE `audit` (`msg` varchar(100)) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;\n" +
	"/***\r\n * Triggers; it's\r\n ***/\r\n\r\n-- a trigger\r\n" +
	"DELIMITER ;;\n" +
	"/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`%`*/ /*!50003 TRIGGER `orders_ai` AFTER INSERT ON `orders` FOR EACH ROW BEGIN INSERT INTO audit VALUES (CONCAT('new ',NEW.id)); END */;;\n" +
	"DELIMITER $$\n" +
	"CREATE DEFINER=`app`@`localhost` PROCEDURE `cnt`() BEGIN SELECT COUNT(*) FROM orders; END$$\n" +
	"CREATE PROCEDURE `find`(IN n varchar(50)) BEGIN SELECT id FROM orders WHERE note = n; END$$\n" +
	"DELIMITER ;\n" +
	"/*!50001 CREATE ALGORITHM=UNDEFINED DEFINER=`app`@`%` SQL SECURITY DEFINER VIEW `v` AS select id from orders */;\n" +
	"INSERT INTO orders(note) VALUES ('four');\n"

func defaultEngines() string {
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "linux/amd64", "windows/amd64":
		return "mysql@8.4,mysql@8.0,mariadb@11.8,mariadb@10.11"
	default: // MariaDB publishes no archives for these platforms.
		return "mysql@8.4,mysql@8.0"
	}
}

type box struct {
	t   *testing.T
	bin string
	env []string
}

func (b box) try(args ...string) (stdout, stderr string, code int) {
	b.t.Helper()
	cmd := exec.Command(b.bin, args...)
	cmd.Env = b.env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	start := time.Now()
	err := cmd.Run()
	if cmd.ProcessState == nil {
		b.t.Fatalf("start dbbox: %v", err)
	}
	b.t.Logf("dbbox %.60q: exit %d, %v", strings.Join(args, " "), cmd.ProcessState.ExitCode(), time.Since(start).Round(time.Millisecond))
	return strings.ReplaceAll(out.String(), "\r\n", "\n"), errb.String(), cmd.ProcessState.ExitCode()
}

func (b box) run(args ...string) string {
	b.t.Helper()
	stdout, stderr, code := b.try(args...)
	if code != 0 {
		b.t.Fatalf("dbbox %q: exit %d\n%s%s", args, code, stdout, stderr)
	}
	return stdout
}

func (b box) query(name, sql, want string) {
	b.t.Helper()
	if got := strings.TrimSpace(b.run("sql", name, "-e", sql, "--", "-N", "-B")); got != want {
		b.t.Errorf("%s: got %q, want %q", sql, got, want)
	}
}

func (b box) serverPID(name string) int {
	b.t.Helper()
	var out struct {
		Instance struct {
			PID int `json:"pid"`
		} `json:"sandbox"`
	}
	if err := json.Unmarshal([]byte(b.run("inspect", name, "--json")), &out); err != nil {
		b.t.Fatal(err)
	}
	if out.Instance.PID == 0 {
		b.t.Fatal("no server PID in inspect --json")
	}
	return out.Instance.PID
}

func processAlive(t *testing.T, pid int) bool {
	t.Helper()
	if runtime.GOOS == "windows" {
		out, err := exec.Command("tasklist", "/NH", "/FI", "PID eq "+strconv.Itoa(pid)).Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(out), " "+strconv.Itoa(pid)+" ")
	}
	return exec.Command("kill", "-0", strconv.Itoa(pid)).Run() == nil
}

func waitGone(t *testing.T, pid int) {
	t.Helper()
	for range 50 {
		if !processAlive(t, pid) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("server process %d is still running", pid)
}

func TestRealEngines(t *testing.T) {
	work := t.TempDir()
	bin := filepath.Join(work, "dbbox")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if given := os.Getenv("DBBOX_TEST_BIN"); given != "" {
		bin = given
	} else if out, err := exec.Command("go", "build", "-o", bin, "github.com/ProdMask/dbbox/cmd/dbbox").CombinedOutput(); err != nil {
		t.Fatalf("build dbbox: %v\n%s", err, out)
	}

	dumpFile := filepath.Join(work, "shop.sql.gz")
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(dump))
	_ = zw.Close()
	if err := os.WriteFile(dumpFile, gz.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(work, "executed")
	hostile := filepath.Join(work, "hostile.sql")
	if err := os.WriteFile(hostile, []byte("CREATE TABLE a (i int);\n\\! echo x > \""+marker+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	home := filepath.Join(work, "home")
	cache, keepCache := os.Getenv("DBBOX_TEST_CACHE"), true
	if cache == "" {
		cache, keepCache = filepath.Join(work, "cache"), false
	}
	b := box{t: t, bin: bin, env: append(os.Environ(), "DBBOX_HOME="+home, "DBBOX_CACHE="+cache)}
	t.Cleanup(func() { b.try("down", "--all", "--rm") })

	engines := os.Getenv("DBBOX_TEST_ENGINES")
	if engines == "" {
		engines = defaultEngines()
	}
	installed := os.Getenv("DBBOX_TEST_INSTALLED")
	for _, engine := range strings.Split(strings.Trim(engines+","+installed, ","), ",") {
		t.Run(engine, func(t *testing.T) {
			b := box{t: t, bin: b.bin, env: b.env}
			if !strings.Contains(installed, engine) {
				b.run("engine", "install", engine)
			}

			b.run("up", "--engine", engine, "--name", "shop", "--from", dumpFile)
			b.query("shop", "SELECT COUNT(*) FROM orders", "4")
			b.query("shop", "SELECT note FROM orders WHERE id=3", "Ελληνικά")
			b.query("shop", "SELECT msg FROM audit", "new 4")
			b.query("shop", "CALL cnt()", "4")
			b.query("shop", "CALL find('four')", "4")
			b.query("shop", "SELECT COUNT(*) FROM v", "4")
			b.query("shop", "SELECT @@bind_address", "127.0.0.1")
			if _, _, code := b.try("sql", "shop", "--role", "ro", "-e", "DELETE FROM orders"); code == 0 || code == 125 {
				t.Error("the ro account can delete rows")
			}

			b.run("snap", "save", "shop", "clean")
			b.query("shop", "DELETE FROM orders; SELECT COUNT(*) FROM orders", "0")
			b.run("snap", "restore", "shop", "clean")
			b.query("shop", "SELECT COUNT(*) FROM orders", "4")

			pid := b.serverPID("shop")
			b.run("down", "shop")
			waitGone(t, pid)
			b.run("up", "--name", "shop")
			b.query("shop", "SELECT COUNT(*) FROM orders", "4")

			keepsLiveData(t, b, home)

			pid = b.serverPID("shop")
			b.run("down", "shop", "--rm")
			waitGone(t, pid)

			_, stderr, code := b.try("up", "--engine", engine, "--name", "bad", "--from", hostile)
			if code != 3 || !strings.Contains(stderr, "refused") {
				t.Errorf("hostile dump: exit %d, stderr %q", code, stderr)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Error("hostile dump ran a command")
			}

			child := []string{"sh", "-c", "exit 7"}
			if runtime.GOOS == "windows" {
				child = []string{"cmd", "/c", "exit 7"}
			}
			if _, stderr, code := b.try(append([]string{"run", "--engine", engine, "--from", dumpFile, "--"}, child...)...); code != 7 {
				t.Errorf("run: exit %d, want the child's 7\n%s", code, stderr)
			}
			if out := b.run("ls"); strings.Contains(out, "shop") || strings.Contains(out, "bad") {
				t.Errorf("sandboxes left:\n%s", out)
			}
			if left, _ := filepath.Glob(filepath.Join(home, "s", "i", "*")); len(left) != 0 {
				t.Errorf("folders left: %q", left)
			}
			if !keepCache && !strings.Contains(installed, engine) {
				// Two big servers at once may not fit on the disk.
				b.run("engine", "rm", engine, "--prune-templates")
			}
		})
	}
}

// keepsLiveData writes "stopped" into the state file of a running server.
// Deleting must notice that a server still uses the folder.
func keepsLiveData(t *testing.T, b box, home string) {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(home, "s", "i", "*", "runtime.json"))
	if len(files) != 1 {
		t.Fatalf("want one runtime.json, got %q", files)
	}
	good, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(good, &state); err != nil {
		t.Fatal(err)
	}
	state["state"] = "stopped"
	for key := range state {
		if strings.HasSuffix(key, "_pid") || strings.HasSuffix(key, "_start_id") || strings.HasSuffix(key, "_ns") {
			delete(state, key)
		}
	}
	wrong, _ := json.Marshal(state)
	if err := os.WriteFile(files[0], wrong, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, code := b.try("rm", "shop"); code == 0 {
		t.Error("rm deleted the folder of a running server")
	}
	b.try("prune", "--older-than", "1s")
	if err := os.WriteFile(files[0], good, 0o600); err != nil {
		t.Fatal(err)
	}
	b.query("shop", "SELECT COUNT(*) FROM orders", "4")
}
