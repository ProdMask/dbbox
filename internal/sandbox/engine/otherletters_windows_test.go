package engine

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func hasOtherLetters(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r > 0x7f })
}

func TestServerPathsWithOtherLetters(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Σωτήρης")
	data := filepath.Join(root, "data")
	bin := filepath.Join(root, "engine", "bin")
	for _, d := range []string{data, bin} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, exe := range []string{"mysqld.exe", "mariadbd.exe", "mariadb-install-db.exe"} {
		if err := os.WriteFile(filepath.Join(bin, exe), nil, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sandbox.PlainPath(root); err != nil {
		t.Skipf("no short names on this volume: %v", err)
	}
	cfg := StartConfig{
		BaseDir: filepath.Join(root, "engine"), DataDir: data, TmpDir: root, EmptyDir: root,
		ErrorLogPath: filepath.Join(root, "error.log"), InitSQLPath: filepath.Join(root, "init.sql"), Port: 23100,
		Inst: sandbox.Instance{Version: "8.4.13", LCTN: 1},
	}
	for _, tc := range []struct {
		drv  Driver
		want bool
	}{{&mysqlDriver{}, false}, {&mariadbDriver{}, true}} {
		exe, args, err := tc.drv.BuildStartArgs(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(exe, root) {
			t.Errorf("%s: the program itself keeps its path, got %q", tc.drv.Family(), exe)
		}
		if hasOtherLetters(strings.Join(args, " ")) != tc.want {
			t.Errorf("%s: arguments %q", tc.drv.Family(), args)
		}
	}
	_, args, err := (&mysqlDriver{}).buildInitTemplateCmd(cfg.BaseDir, data, TemplateConfig{LCTN: 1, Version: "8.4.13"})
	if err != nil || hasOtherLetters(strings.Join(args, " ")) {
		t.Errorf("mysql template arguments %q, %v", args, err)
	}

	short, err := sandbox.PlainPath(data)
	if err != nil {
		t.Fatal(err)
	}
	const owner = "deadbeef0123456789abcdef01234567"
	for reported, ok := range map[string]bool{short: true, short + `\`: true, data: true, root: false, filepath.Join(root, "gone"): false} {
		db := sql.OpenDB(&mockSQLConnector{dataDir: reported, ownerID: owner})
		if err := verifyOwnershipCommon(context.Background(), db, data, owner); (err == nil) != ok {
			t.Errorf("server reports %q: %v, want ok: %v", reported, err, ok)
		}
	}
}
