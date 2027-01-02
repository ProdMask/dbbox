package manager

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
)

// newSettings are others than those of a sandbox made by settingsHarness.
func newSettings() UpOptions {
	return UpOptions{
		Name: "shop", Port: 23333, RAM: "256M", MinFreeRAMMB: 100, SQLMode: "TRADITONAL", Timezone: "+02:00",
		BootTimeout: "90s", TTL: "8h", IdleTTL: "30m",
	}
}

// settingsHarness has a stopped sandbox "shop" with settings of its own.
func settingsHarness(t *testing.T) (*testHarness, sandbox.Instance, *[]string) {
	t.Helper()
	ctx := context.Background()
	h := newTestHarness(t, nil)
	warnings := &[]string{}
	h.mgr.Warn = func(msg string) { *warnings = append(*warnings, msg) }
	if _, err := h.mgr.Up(ctx, UpOptions{Name: "shop", Port: 23222, RAM: "64M", MinFreeRAMMB: 50, SQLMode: "ANSI", TTL: "1h"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.mgr.Down(ctx, DownOptions{Name: "shop"}); err != nil {
		t.Fatal(err)
	}
	return h, onlyInstance(t, h), warnings
}

// The next plain "up" must not fail because of a port or a typo that nobody asks for
// any more.
func TestFailedStartPutsTheSettingsBack(t *testing.T) {
	noStart := errors.New("no start")
	change := func(t *testing.T, h *testHarness, id string, do func(*sandbox.Instance)) {
		inst := storedInstance(t, h, id)
		do(&inst)
		if err := sandbox.WriteInstance(h.mgr.Layout.InstanceJSONPath(id), inst); err != nil {
			t.Error(err)
		}
	}
	for name, during := range map[string]func(t *testing.T, h *testHarness, id string, want *sandbox.Instance, cancel func()){
		"the server does not start": func(*testing.T, *testHarness, string, *sandbox.Instance, func()) {},
		"Ctrl+C":                    func(_ *testing.T, _ *testHarness, _ string, _ *sandbox.Instance, cancel func()) { cancel() },
		"another command has changed one of them": func(t *testing.T, h *testHarness, id string, want *sandbox.Instance, _ func()) {
			change(t, h, id, func(i *sandbox.Instance) { i.RAM = "128M" })
			want.RAM = "128M"
		},
		"the supervisor has written other fields": func(t *testing.T, h *testHarness, id string, want *sandbox.Instance, _ func()) {
			change(t, h, id, func(i *sandbox.Instance) { i.LastPort, i.ActiveSnapshot, i.Provenance = 23999, "clean", "x" })
			want.LastPort, want.ActiveSnapshot, want.Provenance = 23999, "clean", "x"
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, want, warnings := settingsHarness(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h.sup.beforeStart = func(inst sandbox.Instance) error {
				if inst.PinnedPort != 23333 || inst.SQLMode != "TRADITONAL" {
					t.Errorf("started with %+v", inst)
				}
				during(t, h, inst.ID, &want, cancel)
				return noStart
			}
			if _, err := h.mgr.Up(ctx, newSettings()); !errors.Is(err, noStart) {
				t.Errorf("Up = %v", err)
			}
			got := storedInstance(t, h, want.ID)
			got.UpdatedAt = want.UpdatedAt
			if got != want {
				t.Errorf("stored %+v\nwant   %+v", got, want)
			}
			if len(*warnings) > 0 {
				t.Errorf("warnings: %q", *warnings)
			}
		})
	}
}

func TestSettingsThatCannotBePutBack(t *testing.T) {
	defer func(d time.Duration) { undoTimeout = d }(undoTimeout)
	undoTimeout = 300 * time.Millisecond
	for name, during := range map[string]func(t *testing.T, h *testHarness, id string){
		"the sandbox runs": func(_ *testing.T, h *testHarness, id string) {
			h.sup.states[id] = sandbox.RuntimeState{State: sandbox.StateRunning}
		},
		"another command has the lock": func(t *testing.T, h *testHarness, id string) {
			lock, err := flock.Acquire(context.Background(), h.mgr.Layout.InstanceLockPath(id))
			if err != nil {
				t.Error(err)
			}
			t.Cleanup(func() { _ = lock.Release() })
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, inst, warnings := settingsHarness(t)
			h.sup.beforeStart = func(sandbox.Instance) error {
				during(t, h, inst.ID)
				return errors.New("no start")
			}
			if _, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop", Port: 23333, SQLMode: "ORACLE"}); err == nil {
				t.Error("no error")
			}
			if got := storedInstance(t, h, inst.ID); got.PinnedPort != 23333 || got.SQLMode != "ORACLE" {
				t.Errorf("stored %+v", got)
			}
			if got := strings.Join(*warnings, "\n"); !strings.Contains(got, "--port, --sql-mode") || strings.Contains(got, "--ttl") {
				t.Errorf("warnings: %q", *warnings)
			}
		})
	}
}

// Zero is also what an option has that nobody gave, so "given" is a fact of its own.
func TestSettingsGoBackToTheirDefault(t *testing.T) {
	ctx := context.Background()
	reset := UpOptions{Name: "shop", PortGiven: true, CPUsGiven: true, MinFreeRAMGiven: true, SQLModeGiven: true, TTL: "0s"}
	setCPUs := func(t *testing.T, h *testHarness, inst sandbox.Instance) {
		inst.CPUs = 2
		if err := sandbox.WriteInstance(h.mgr.Layout.InstanceJSONPath(inst.ID), inst); err != nil {
			t.Fatal(err)
		}
	}
	check := func(t *testing.T, got sandbox.Instance) {
		t.Helper()
		if got.PinnedPort != 0 || got.CPUs != 0 || got.MinFreeRAMMB != 0 || got.SQLMode != "" || got.TTL != "0s" || got.RAM != "64M" {
			t.Errorf("stored %+v", got)
		}
	}
	t.Run("stopped", func(t *testing.T) {
		h, inst, _ := settingsHarness(t)
		setCPUs(t, h, inst)
		if _, err := h.mgr.Up(ctx, UpOptions{Name: "shop"}); err != nil {
			t.Fatal(err)
		}
		if got := storedInstance(t, h, inst.ID); got.PinnedPort != 23222 || got.CPUs != 2 || got.MinFreeRAMMB != 50 || got.SQLMode != "ANSI" || got.TTL != "1h" {
			t.Errorf("without options: stored %+v", got)
		}
		if _, err := h.mgr.Down(ctx, DownOptions{Name: "shop"}); err != nil {
			t.Fatal(err)
		}
		res, err := h.mgr.Up(ctx, reset)
		if err != nil || res.Port == 23222 || len(flagWarnings(res.Warnings)) > 0 {
			t.Errorf("Up: port %d, warnings %q, %v", res.Port, res.Warnings, err)
		}
		check(t, storedInstance(t, h, inst.ID))
	})
	t.Run("running", func(t *testing.T) {
		h, inst, _ := settingsHarness(t)
		setCPUs(t, h, inst)
		if _, err := h.mgr.Up(ctx, UpOptions{Name: "shop"}); err != nil {
			t.Fatal(err)
		}
		res, err := h.mgr.Up(ctx, reset)
		if err != nil || res.Port != 23222 {
			t.Errorf("Up: port %d, %v", res.Port, err)
		}
		all := strings.Join(res.Warnings, "\n")
		for _, flag := range []string{"--port 0 ", "--cpus 0 ", "--sql-mode default ", "--ttl 0s "} {
			if !strings.Contains(all, flag) {
				t.Errorf("no warning about %s in %q", flag, all)
			}
		}
		got := storedInstance(t, h, inst.ID)
		check(t, got)
		if got.LastPort != 0 {
			t.Errorf("last port %d, it would be taken again", got.LastPort)
		}
	})
	t.Run("another last port", func(t *testing.T) {
		h, inst, _ := settingsHarness(t)
		inst.LastPort = 23555
		if err := sandbox.WriteInstance(h.mgr.Layout.InstanceJSONPath(inst.ID), inst); err != nil {
			t.Fatal(err)
		}
		if res, err := h.mgr.Up(ctx, UpOptions{Name: "shop", PortGiven: true}); err != nil || res.Port != 23555 {
			t.Errorf("Up: port %d, %v, want the last automatic one", res.Port, err)
		}
	})
	t.Run("no fixed port", func(t *testing.T) {
		h := newTestHarness(t, nil)
		inst := upStopped(t, h, "shop")
		last := storedInstance(t, h, inst.ID).LastPort
		if res, err := h.mgr.Up(ctx, UpOptions{Name: "shop", PortGiven: true}); err != nil || res.Port != last {
			t.Errorf("Up: port %d, %v, want %d again", res.Port, err, last)
		}
		if res, err := h.mgr.Up(ctx, UpOptions{Name: "shop", PortGiven: true}); err != nil || len(flagWarnings(res.Warnings)) > 0 {
			t.Errorf("Up while it runs: %q, %v", res.Warnings, err)
		}
	})
}

func TestSQLModeOption(t *testing.T) {
	for in, want := range map[string]struct {
		mode  string
		given bool
	}{"": {"", false}, "default": {"", true}, " Default ": {"", true}, "ANSI": {"ANSI", true}} {
		if mode, given := SQLModeOption(in); mode != want.mode || given != want.given {
			t.Errorf("SQLModeOption(%q) = %q, %t", in, mode, given)
		}
	}
}

// A mode with a typo can also have been stored while the sandbox was running.
func TestHintAboutTheStoredSQLMode(t *testing.T) {
	for line, want := range map[string]bool{
		"[ERROR] mysqld: Error while setting value 'TRADITONAL' to 'sql_mode'.": true,
		"[ERROR] mariadbd: Error while setting value 'X' to 'sql-mode'":         true,
		"[ERROR] InnoDB: The disk is full":                                      false,
		"":                                                                      false,
	} {
		h, inst, _ := settingsHarness(t)
		log := h.mgr.Layout.ErrorLogPath(inst.ID)
		old := "an older start: sql_mode\n"
		if err := os.WriteFile(log, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		h.sup.beforeStart = func(sandbox.Instance) error {
			if err := os.WriteFile(log, []byte(old+line), 0o600); err != nil {
				t.Error(err)
			}
			return sandbox.NewExitErrorWithHint(sandbox.ExitRuntime, "no start", "its own hint", nil)
		}
		_, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop"})
		if err == nil || strings.Contains(err.Error(), "--sql-mode default") != want || !strings.Contains(err.Error(), "its own hint") {
			t.Errorf("logged %q: %v, want the hint: %t", line, err, want)
		}
		// Who gives a wrong mode must not lose the right one that is stored.
		if err := os.WriteFile(log, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = h.mgr.Up(context.Background(), UpOptions{Name: "shop", SQLMode: "TRADITONAL", SQLModeGiven: true})
		if err == nil || strings.Contains(err.Error(), "--sql-mode default") || strings.Contains(err.Error(), "keeps the one that it had") != want {
			t.Errorf("logged %q with a mode of this command: %v", line, err)
		}
	}
}
