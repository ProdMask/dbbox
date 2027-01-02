package manager

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/internal/waiting"
	"github.com/ProdMask/dbbox/internal/sandbox/snapshot"
)

// One command creates the sandbox, the others wait for it and find it.
func TestSeveralCommandsCreateTheSameSandbox(t *testing.T) {
	for _, dump := range []bool{false, true} {
		h := newTestHarness(t, nil)
		t.Setenv(fakeClientHelperEnv, "ok")
		opts := UpOptions{Name: "shop"}
		if dump {
			opts.FromDump = writeDump(t, h)
		}
		actions := map[UpAction]int{}
		exists := 0
		var mu sync.Mutex
		var wg sync.WaitGroup
		for range 6 {
			wg.Go(func() {
				res, err := h.mgr.Up(context.Background(), opts)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					actions[res.Action]++
				case sandbox.ReasonOf(err) == sandbox.ReasonExists:
					exists++
				default:
					t.Errorf("dump %t: %v", dump, err)
				}
			})
		}
		wg.Wait()
		if dump && (actions[UpCreated] != 1 || exists != 5) || !dump && (actions[UpCreated] != 1 || actions[UpAttached] != 5) {
			t.Errorf("dump %t: %v, %d times exists", dump, actions, exists)
		}
		onlyInstance(t, h)
	}
}

func TestUpWaitsForTheNameLock(t *testing.T) {
	defer func(d time.Duration) { waiting.Interval = d }(waiting.Interval)
	waiting.Interval = 20 * time.Millisecond
	h := newTestHarness(t, nil)
	upStopped(t, h, "shop")
	lock, err := flock.Acquire(context.Background(), h.mgr.Layout.NameLockPath("SHOP")) // the file system may not tell them apart
	if err != nil {
		t.Fatal(err)
	}
	if err := lock.WriteHolderInfo(4711); err != nil {
		t.Fatal(err)
	}
	for _, opts := range []UpOptions{{Name: "shop"}, {Name: "Shop"}, {Name: "shop", Recreate: true}} {
		h.progress.Reset()
		ctx, cancel := context.WithCancel(context.Background())
		h.progress.then("process 4711", cancel)
		if _, err := h.mgr.Up(ctx, opts); sandbox.ReasonOf(err) != sandbox.ReasonCanceled {
			t.Errorf("Up %s = %v", opts.Name, err)
		}
		if got := h.progress.String(); !strings.Contains(got, "process 4711") || !strings.Contains(got, opts.Name) {
			t.Errorf("Up %s says %q", opts.Name, got)
		}
	}
	if _, err := h.mgr.Up(context.Background(), UpOptions{Name: "blog"}); err != nil {
		t.Errorf("another name: %v", err)
	}
	time.AfterFunc(100*time.Millisecond, func() { _ = lock.Release() })
	if res, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop"}); err != nil || res.Action != UpStarted {
		t.Errorf("Up after the release = %v, %v", res.Action, err)
	}
}

// Nobody needs the lock for a sandbox that is complete: the start has its own.
func TestNameLockIsFreeDuringAnOrdinaryStart(t *testing.T) {
	h := newTestHarness(t, nil)
	free := func() bool {
		lock, ok, err := flock.TryAcquire(h.mgr.Layout.NameLockPath("shop"))
		if err != nil {
			t.Error(err)
		}
		_ = lock.Release()
		return ok
	}
	wantFree := false
	h.sup.beforeStart = func(sandbox.Instance) error {
		if free() != wantFree {
			t.Errorf("the lock is free: %t, want %t", !wantFree, wantFree)
		}
		return nil
	}
	upStopped(t, h, "shop")
	wantFree = true
	if _, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop"}); err != nil {
		t.Fatal(err)
	}
	wantFree = false
	if _, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop", Recreate: true}); err != nil {
		t.Fatal(err)
	}
	if !free() {
		t.Error("the lock is still held")
	}
}

// The gate is asked while the command has the lock. Without the check both would
// wait for each other.
func TestLoadGateThatWantsTheSameSandbox(t *testing.T) {
	var h *testHarness
	var inside, other error
	h = newTestHarness(t, func(ctx context.Context, _ string, _ sandbox.GateOptions) (sandbox.GateResult, error) {
		_, inside = h.mgr.Up(ctx, UpOptions{Name: "Shop"})
		_, other = h.mgr.Up(ctx, UpOptions{Name: "blog"})
		return sandbox.GateResult{}, nil
	})
	t.Setenv(fakeClientHelperEnv, "ok")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := h.mgr.Up(ctx, UpOptions{Name: "shop", FromDump: writeDump(t, h)}); err != nil {
		t.Fatal(err)
	}
	if sandbox.ReasonOf(inside) != sandbox.ReasonBusy || ctx.Err() != nil {
		t.Errorf("Up of the same sandbox in the gate = %v", inside)
	}
	if other != nil {
		t.Errorf("Up of another sandbox in the gate = %v", other)
	}
}

// "rm" takes the sandbox away between the look of "up" and its work.
func TestUpStartsOverWhenTheSandboxIsRemoved(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)
	old := upStopped(t, h, "shop")
	starts := 0
	h.sup.beforeStart = func(inst sandbox.Instance) error {
		if starts++; inst.ID != old.ID {
			return nil
		}
		if err := h.mgr.Remove(ctx, "shop", true); err != nil {
			t.Error(err)
		}
		return sandbox.NewExitError(sandbox.ExitRuntime, "instance removed concurrently", nil).Because(sandbox.ReasonNotFound)
	}
	res, err := h.mgr.Up(ctx, UpOptions{Name: "shop"})
	if err != nil || res.Action != UpCreated || res.Instance.ID == old.ID || starts != 2 {
		t.Errorf("Up = %v, %v after %d starts", res.Action, err, starts)
	}

	starts = 0
	h.sup.beforeStart = func(sandbox.Instance) error {
		starts++
		return sandbox.NewExitError(sandbox.ExitRuntime, "instance removed concurrently", nil).Because(sandbox.ReasonNotFound)
	}
	if _, err := h.mgr.Down(ctx, DownOptions{Name: "shop"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.mgr.Up(ctx, UpOptions{Name: "shop"}); sandbox.ReasonOf(err) != sandbox.ReasonNotFound || starts != 4 {
		t.Errorf("Up = %v after %d starts, want 4", err, starts)
	}
}

func TestSandboxRemovedDuringTheWork(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)
	inst := upStopped(t, h, "shop")
	if err := h.mgr.Remove(ctx, "shop", true); err != nil {
		t.Fatal(err)
	}
	if err := h.mgr.finishLoad(ctx, inst.ID, "x", &inst); sandbox.ReasonOf(err) != sandbox.ReasonNotFound || !strings.Contains(fmt.Sprint(err), `"shop"`) {
		t.Errorf("finishLoad = %v (%q)", err, sandbox.ReasonOf(err))
	}
	if _, err := h.mgr.Snapshotter.Save(ctx, inst, snapshot.SaveOptions{Name: "s"}); sandbox.ReasonOf(err) != sandbox.ReasonNotFound {
		t.Errorf("Save = %v (%q)", err, sandbox.ReasonOf(err))
	}
	if _, err := h.mgr.buildUpResult(inst, sandbox.RuntimeState{State: sandbox.StateRunning}, 0, 0, UpStarted, "", nil); sandbox.ReasonOf(err) != sandbox.ReasonNotFound {
		t.Errorf("buildUpResult = %v (%q)", err, sandbox.ReasonOf(err))
	}
	if _, err := os.Stat(h.mgr.Layout.InstanceDir(inst.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the folder is back: %v", err)
	}
}

// The command that loaded the dump was killed: its lock is free.
func TestInterruptedLoadHasAReason(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)
	inst := upStopped(t, h, "shop")
	inst = storedInstance(t, h, inst.ID)
	inst.LoadState = sandbox.LoadStateLoading
	if err := sandbox.WriteInstance(h.mgr.Layout.InstanceJSONPath(inst.ID), inst); err != nil {
		t.Fatal(err)
	}
	if _, err := h.mgr.Up(ctx, UpOptions{Name: "shop"}); sandbox.ReasonOf(err) != sandbox.ReasonNotLoaded || !strings.Contains(fmt.Sprint(err), "--recreate") {
		t.Errorf("Up = %v (%q)", err, sandbox.ReasonOf(err))
	}
	if _, err := h.mgr.SnapSave(ctx, "shop", snapshot.SaveOptions{Name: "s"}); sandbox.ReasonOf(err) != sandbox.ReasonNotLoaded {
		t.Errorf("SnapSave = %v (%q)", err, sandbox.ReasonOf(err))
	}
	if got := storedInstance(t, h, inst.ID); got != inst {
		t.Errorf("the sandbox was changed: %+v", got)
	}
}
