package manager

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestSandboxInAFolderWithOtherLetters(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Σωτήρης")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := sandbox.PlainPath(home); err != nil {
		t.Skipf("no short names on this volume: %v", err)
	}
	h := newTestHarness(t, nil)
	layout, err := sandbox.ResolveLayout(sandbox.Options{
		CacheDir: filepath.Join(home, "cache"), StateDir: filepath.Join(home, "s"), RuntimeDir: filepath.Join(home, "rt"),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.mgr.Layout = layout
	h.sup.layout = layout
	for spec, keepsPath := range map[string]bool{"mysql@8.4": false, "mariadb@11.8": true} {
		name := strings.NewReplacer("@", "-", ".", "-").Replace(spec)
		res, err := h.mgr.Up(context.Background(), UpOptions{Name: name, Engine: spec})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(res.CredentialsFile, home) {
			t.Errorf("%s: output must keep the real path, got %q", spec, res.CredentialsFile)
		}
		cmd, err := h.mgr.SQLClientCommand(context.Background(), name, sandbox.RoleRW)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(cmd.Args[0], "Σωτήρης") != keepsPath {
			t.Errorf("%s: the client gets %q", spec, cmd.Args[0])
		}
		if _, err := os.Stat(strings.TrimPrefix(cmd.Args[0], "--defaults-file=")); err != nil {
			t.Errorf("%s: %v", spec, err)
		}
		cmd.Cleanup()
		if _, err := os.Stat(cmd.DefaultsFile); !os.IsNotExist(err) {
			t.Errorf("%s: the option file is still there: %v", spec, err)
		}
	}
}
