package manager

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestEngineRemove_NamesTheSandboxesThatUseIt(t *testing.T) {
	h := newTestHarness(t, nil)
	dir := cachedEngine(t, h) // mysql 8.4.13
	ctx := context.Background()
	for _, name := range []string{"shop", "blog"} {
		if _, err := h.mgr.Up(ctx, UpOptions{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.mgr.Down(ctx, DownOptions{Name: "blog"}); err != nil {
		t.Fatal(err)
	}
	// These don't need the cached engine.
	for name, change := range map[string]func(*sandbox.Instance){
		"other":  func(i *sandbox.Instance) { i.Version = "8.4.12" },
		"family": func(i *sandbox.Instance) { i.Engine = "mariadb" },
		"given":  func(i *sandbox.Instance) { i.EngineDir = h.rootDir },
	} {
		res, err := h.mgr.Up(ctx, UpOptions{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		change(&res.Instance)
		if err := sandbox.WriteInstance(h.mgr.Layout.InstanceJSONPath(res.Instance.ID), res.Instance); err != nil {
			t.Fatal(err)
		}
	}

	_, err := h.mgr.EngineRemove(ctx, "mysql@8.4", EngineRemoveOptions{})
	if err == nil || !strings.Contains(err.Error(), "blog, shop") || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("got %v, want the names of both sandboxes", err)
	}
	for _, name := range []string{"other", "family", "given"} {
		if strings.Contains(err.Error(), name) {
			t.Errorf("%s does not use the engine: %v", name, err)
		}
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("the engine is gone: %v", err)
	}
	if _, err := h.mgr.EngineRemove(ctx, "mysql@8.4", EngineRemoveOptions{Force: true}); err != nil {
		t.Fatalf("--force: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the engine is still there: %v", err)
	}
}

func TestEngineRemove_SeesARunCommand(t *testing.T) {
	h := newTestHarness(t, nil)
	cachedEngine(t, h)
	ctx := context.Background()
	err := h.mgr.RunEphemeral(ctx, RunOptions{}, func(UpResult, []string) error {
		if _, err := h.mgr.EngineRemove(ctx, "mysql@8.4", EngineRemoveOptions{}); err == nil || !strings.Contains(err.Error(), "'run'") {
			t.Errorf("got %v, want the running command", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.mgr.EngineRemove(ctx, "mysql@8.4", EngineRemoveOptions{}); err != nil {
		t.Errorf("after the command: %v", err)
	}
}
