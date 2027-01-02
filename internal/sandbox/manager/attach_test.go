package manager

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestUp_TellsWhichSettingsARunningSandboxDoesNotTake(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()
	first, err := h.mgr.Up(ctx, UpOptions{Name: "shop", RAM: "64M"})
	if err != nil {
		t.Fatal(err)
	}
	port := first.RuntimeState.Port

	same := UpOptions{Name: "shop", RAM: "65536K", Port: port, TTL: "0s", Timezone: "+00:00"}
	res, err := h.mgr.Up(ctx, same)
	if err != nil || res.Action != UpAttached || len(flagWarnings(res.Warnings)) > 0 {
		t.Fatalf("same settings: attached=%v warnings=%q err=%v", res.Action, res.Warnings, err)
	}

	other := UpOptions{
		Name: "shop", Port: 23777, RAM: "256M", CPUs: 2, SQLMode: "ANSI", Timezone: "+02:00", TTL: "8h", IdleTTL: "30m",
		EngineDir: filepath.Join(h.rootDir, "fake-engine"), BootTimeout: "90s",
	}
	if checkCPUs(1) != nil {
		other.CPUs = 0
	}
	for i := 0; i < 2; i++ { // The second time the values are stored, but still not in use.
		res, err = h.mgr.Up(ctx, other)
		if err != nil || res.Action != UpAttached || res.RuntimeState.Port != port {
			t.Fatalf("attached=%v port=%d err=%v", res.Action, res.RuntimeState.Port, err)
		}
		all := strings.Join(res.Warnings, "\n")
		for _, flag := range []string{"--port 23777", "--buffer-pool 256M", "--sql-mode ANSI", "--timezone +02:00", "--ttl 8h", "--idle-ttl 30m", "--engine-dir"} {
			if !strings.Contains(all, flag) {
				t.Errorf("run %d: no warning about %s in %q", i, flag, all)
			}
		}
	}
	inst, err := sandbox.ReadInstance(h.mgr.Layout.InstanceJSONPath(first.Instance.ID))
	if err != nil {
		t.Fatal(err)
	}
	if inst.PinnedPort != 23777 || inst.RAM != "256M" || inst.TTL != "8h" || inst.IdleTTL != "30m" || inst.SQLMode != "ANSI" || inst.Timezone != "+02:00" || inst.BootTimeout != "90s" {
		t.Errorf("not stored for the next start: %+v", inst)
	}
	if inst.EngineDir != "" {
		t.Errorf("the engine of a running server was changed to %q", inst.EngineDir)
	}

	if _, err := h.mgr.Down(ctx, DownOptions{Name: "shop"}); err != nil {
		t.Fatal(err)
	}
	res, err = h.mgr.Up(ctx, UpOptions{Name: "shop"})
	if err != nil || res.Action == UpAttached || res.RuntimeState.Port != 23777 || len(flagWarnings(res.Warnings)) > 0 {
		t.Fatalf("next start: attached=%v port=%d warnings=%q err=%v", res.Action, res.RuntimeState.Port, res.Warnings, err)
	}
}

// flagWarnings leaves out the one about long paths in the temp folder.
func flagWarnings(warnings []string) []string {
	var out []string
	for _, w := range warnings {
		if strings.HasPrefix(w, "--") {
			out = append(out, w)
		}
	}
	return out
}
