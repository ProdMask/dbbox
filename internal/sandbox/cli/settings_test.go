package cli_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/manager"
)

func TestFlagsThatSwitchASettingBack(t *testing.T) {
	ctx := context.Background()
	h := newCLIHarness(t)
	stored := func() sandbox.Instance {
		t.Helper()
		id, err := h.mgr.ResolveInstanceID(ctx, "shop")
		if err != nil {
			t.Fatal(err)
		}
		inst, err := sandbox.ReadInstance(h.mgr.Layout.InstanceJSONPath(id))
		if err != nil {
			t.Fatal(err)
		}
		return inst
	}
	if _, err := h.mgr.Up(ctx, manager.UpOptions{Name: "shop", Port: 23222, MinFreeRAMMB: 1, SQLMode: "ANSI"}); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		line       string
		port, free int
		mode       string
	}{
		{"up shop", 23222, 1, "ANSI"},
		{"up shop --sql-mode DEFAULT", 23222, 1, ""},
		{"up shop --port 0", 0, 1, ""},
		{"up shop --min-free-ram 0", 0, 0, ""},
	} {
		if code, _, stderr := h.run(ctx, strings.Fields(step.line)...); code != sandbox.ExitOK {
			t.Fatalf("%s: exit %d, %s", step.line, code, stderr)
		}
		if got := stored(); got.PinnedPort != step.port || got.MinFreeRAMMB != step.free || got.SQLMode != step.mode {
			t.Errorf("%s: stored port %d, free RAM %d, sql_mode %q", step.line, got.PinnedPort, got.MinFreeRAMMB, got.SQLMode)
		}
	}
	for _, args := range [][]string{{"up", "shop", "--sql-mode", ""}, {"up", "new", "--sql-mode="}, {"run", "--sql-mode", " ", "--", "true"}} {
		code, _, stderr := h.run(ctx, args...)
		if code == sandbox.ExitOK || !strings.Contains(stderr, "--sql-mode default") || !strings.Contains(stderr, "empty") {
			t.Errorf("%q: exit %d, %s", args, code, stderr)
		}
	}
	if code, _, stderr := h.run(ctx, "up", "new", "--sql-mode", "default", "--port", "0"); code != sandbox.ExitOK {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	if list, err := h.mgr.List(ctx); err != nil || len(list) != 2 || list[0].Instance.SQLMode != "" {
		t.Errorf("a new sandbox with the default: %+v, %v", list, err)
	}
}
