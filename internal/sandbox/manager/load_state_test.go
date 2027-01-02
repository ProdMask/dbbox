package manager

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/loader"
)

// loadFunc is a DumpLoader whose load is the function itself.
type loadFunc func(req loader.ClientLoadRequest) error

func (loadFunc) Inspect(context.Context, string, sandbox.GateOptions) (sandbox.GateResult, error) {
	return sandbox.GateResult{Provenance: "checked"}, nil
}

func (f loadFunc) Load(_ context.Context, req loader.ClientLoadRequest) (loader.ClientLoadResult, error) {
	return loader.ClientLoadResult{}, f(req)
}

func writeDump(t *testing.T, h *testHarness) string {
	t.Helper()
	path := filepath.Join(h.rootDir, "dump.sql")
	if err := os.WriteFile(path, []byte("SELECT 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func onlyInstance(t *testing.T, h *testHarness) sandbox.Instance {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(h.mgr.Layout.StateDir, "i", "*", "instance.json"))
	if err != nil || len(found) != 1 {
		t.Fatalf("instances = %v, %v, want one", found, err)
	}
	inst, err := sandbox.ReadInstance(found[0])
	if err != nil {
		t.Fatal(err)
	}
	return inst
}

// When dbbox is killed in the middle of a load nothing else tells that the data is
// not complete.
func TestUnfinishedLoadIsMarked(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)
	dump := writeDump(t, h)
	var during sandbox.Instance
	h.mgr.Loader = loadFunc(func(loader.ClientLoadRequest) error {
		during = onlyInstance(t, h)
		return nil
	})
	res, err := h.mgr.Up(ctx, UpOptions{Name: "shop", FromDump: dump})
	if err != nil {
		t.Fatal(err)
	}
	if during.LoadState != sandbox.LoadStateLoading || during.Provenance != sandbox.ProvenanceUnverifiedLocal {
		t.Errorf("during the load: %q %q", during.LoadState, during.Provenance)
	}
	if after := onlyInstance(t, h); after.LoadState != "" || after.Provenance != "checked" || res.Instance.LoadState != "" {
		t.Errorf("after the load: %q %q", after.LoadState, after.Provenance)
	}

	// What a killed load leaves.
	if err := sandbox.WriteInstance(h.mgr.Layout.InstanceJSONPath(during.ID), during); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"running", "stopped"} {
		_, err := h.mgr.Up(ctx, UpOptions{Name: "shop"})
		if err == nil || !strings.Contains(err.Error(), "--recreate") {
			t.Errorf("up of a %s sandbox with half a dump = %v, want a hint to --recreate", state, err)
		}
		if _, err := h.mgr.Down(ctx, DownOptions{Name: "shop"}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := h.mgr.List(ctx)
	if err != nil || len(list) != 1 || list[0].Instance.LoadState != sandbox.LoadStateLoading || list[0].RuntimeState.State != sandbox.StateStopped {
		t.Errorf("List = %+v, %v", list, err)
	}
	if res, err := h.mgr.Up(ctx, UpOptions{Name: "shop", FromDump: dump, Recreate: true}); err != nil || res.Instance.LoadState != "" {
		t.Errorf("up --recreate = %q, %v", res.Instance.LoadState, err)
	}
}

func TestRunMarksAnUnfinishedLoad(t *testing.T) {
	h := newTestHarness(t, nil)
	var during sandbox.Instance
	h.mgr.Loader = loadFunc(func(loader.ClientLoadRequest) error {
		during = onlyInstance(t, h)
		return nil
	})
	err := h.mgr.RunEphemeral(context.Background(), RunOptions{UpOptions: UpOptions{FromDump: writeDump(t, h)}}, func(res UpResult, _ []string) error {
		if res.Instance.LoadState != "" || res.Instance.Provenance != "checked" {
			return fmt.Errorf("after the load: %q %q", res.Instance.LoadState, res.Instance.Provenance)
		}
		return nil
	})
	if err != nil {
		t.Error(err)
	}
	if during.LoadState != sandbox.LoadStateLoading || during.Provenance != sandbox.ProvenanceUnverifiedLocal {
		t.Errorf("during the load: %q %q", during.LoadState, during.Provenance)
	}
}

// The log is deleted with the sandbox, so its end is shown first.
func TestFailedCreationShowsTheServerLog(t *testing.T) {
	ctx := context.Background()
	writeLog := func(h *testHarness, id string) {
		var b strings.Builder
		for i := 1; i <= 30; i++ {
			fmt.Fprintf(&b, "log line %d.\n", i)
		}
		if err := os.WriteFile(h.mgr.Layout.ErrorLogPath(id), []byte(b.String()), 0o600); err != nil {
			t.Error(err)
		}
	}
	failLoad := func(h *testHarness) {
		h.mgr.Loader = loadFunc(func(req loader.ClientLoadRequest) error {
			writeLog(h, onlyInstance(t, h).ID)
			return sandbox.NewExitErrorWithHint(sandbox.ExitRuntime, fmt.Sprintf("SQL dump load failed: x (full log: %s)", req.LogFilePath), "look at line 3", nil)
		})
	}
	failBoot := func(h *testHarness) {
		h.sup.beforeStart = func(inst sandbox.Instance) error {
			writeLog(h, inst.ID)
			return errors.New("no start")
		}
	}
	for _, tc := range []struct {
		name     string
		fail     func(*testHarness)
		run      func(*testHarness) error
		wantHint string
		wantKept bool
	}{
		{"start", failBoot, func(h *testHarness) error { _, err := h.mgr.Up(ctx, UpOptions{Name: "shop"}); return err }, "run again with --keep-on-error", false},
		{"load", failLoad, func(h *testHarness) error {
			_, err := h.mgr.Up(ctx, UpOptions{Name: "shop", FromDump: writeDump(t, h)})
			return err
		}, "run again with --keep-on-error", false},
		{"load, kept", failLoad, func(h *testHarness) error {
			_, err := h.mgr.Up(ctx, UpOptions{Name: "shop", FromDump: writeDump(t, h), KeepOnError: true})
			return err
		}, "", true},
		{"start of run", failBoot, func(h *testHarness) error {
			return h.mgr.RunEphemeral(ctx, RunOptions{}, nil)
		}, "'up --keep-on-error'", false},
		{"load of run", failLoad, func(h *testHarness) error {
			return h.mgr.RunEphemeral(ctx, RunOptions{UpOptions: UpOptions{FromDump: writeDump(t, h)}}, nil)
		}, "'up --keep-on-error'", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t, nil)
			tc.fail(h)
			err := tc.run(h)
			if err == nil {
				t.Fatal("no error")
			}
			shown := h.progress.String()
			if !strings.Contains(shown, "log line 30.") || !strings.Contains(shown, "log line 11.") || strings.Contains(shown, "log line 10.") {
				t.Errorf("shown:\n%s\nwant the last 20 lines", shown)
			}
			if tc.wantHint == "" == strings.Contains(err.Error(), "keep-on-error") || !strings.Contains(err.Error(), tc.wantHint) {
				t.Errorf("error %q, want the hint %q", err, tc.wantHint)
			}
			entries, _ := filepath.Glob(filepath.Join(h.mgr.Layout.StateDir, "i", "*"))
			if (len(entries) > 0) != tc.wantKept {
				t.Errorf("left: %v", entries)
			}
			if strings.Contains(err.Error(), h.mgr.Layout.StateDir) != tc.wantKept {
				t.Errorf("error %q names a file, kept = %v", err, tc.wantKept)
			}
			if tc.name == "load" && !strings.Contains(err.Error(), "look at line 3") {
				t.Errorf("error %q has lost its own hint", err)
			}
		})
	}
}

// The dump scan and the engine are checked before the old sandbox is removed. What
// fails later leaves nothing, and the user must know that.
func TestFailedRecreateSaysThatTheOldSandboxIsGone(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)
	upStopped(t, h, "shop")
	h.mgr.Loader = loadFunc(func(loader.ClientLoadRequest) error {
		return sandbox.NewExitError(sandbox.ExitRefusal, "bad statement", nil)
	})
	_, err := h.mgr.Up(ctx, UpOptions{Name: "shop", FromDump: writeDump(t, h), Recreate: true})
	if err == nil || !strings.Contains(err.Error(), `the old sandbox "shop" was removed`) || !strings.Contains(err.Error(), "bad statement") {
		t.Errorf("up --recreate = %v", err)
	}
	if sandbox.ExitCode(err) != sandbox.ExitRefusal {
		t.Errorf("exit code = %d, want that of the cause", sandbox.ExitCode(err))
	}

	upStopped(t, h, "shop")
	h.eng.resolveErr = errors.New("no such engine")
	_, err = h.mgr.Up(ctx, UpOptions{Name: "shop", Recreate: true})
	if err == nil || strings.Contains(err.Error(), "was removed") {
		t.Errorf("up --recreate without an engine = %v", err)
	}
	if len(registeredNames(t, h)) != 1 {
		t.Error("the old sandbox is gone although the engine is missing")
	}
}

// The log of an older start must not be taken for the reason of this failure.
func TestFailedRestartShowsWhatTheServerHasLogged(t *testing.T) {
	h := newTestHarness(t, nil)
	inst := upStopped(t, h, "shop")
	log := h.mgr.Layout.ErrorLogPath(inst.ID)
	if err := os.WriteFile(log, []byte("old line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.sup.startErr = errors.New("no free port")
	if _, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop"}); err == nil || h.progress.String() != "" {
		t.Errorf("up = %v, shown %q", err, h.progress.String())
	}
	h.sup.beforeStart = func(sandbox.Instance) error {
		return os.WriteFile(log, []byte("old line\nnew line\n"), 0o600)
	}
	_, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop"})
	if err == nil || strings.Contains(err.Error(), "keep-on-error") || !strings.Contains(h.progress.String(), "new line") {
		t.Errorf("up = %v, shown %q", err, h.progress.String())
	}
}
