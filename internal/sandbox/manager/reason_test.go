package manager

import (
	"context"
	"errors"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/loader"
	"github.com/ProdMask/dbbox/internal/sandbox/snapshot"
)

func TestReasons(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)
	dump := writeDump(t, h)
	up := func(opts UpOptions) error { _, err := h.mgr.Up(ctx, opts); return err }
	save := func(name string) error {
		_, err := h.mgr.SnapSave(ctx, "shop", snapshot.SaveOptions{Name: name})
		return err
	}
	for _, name := range []string{"shop", "stopped"} {
		if err := up(UpOptions{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.mgr.Down(ctx, DownOptions{Name: "stopped"}); err != nil {
		t.Fatal(err)
	}
	if err := save("clean"); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()

	for name, tc := range map[string]struct {
		want sandbox.Reason
		do   func() error
	}{
		"down, unknown":             {sandbox.ReasonNotFound, func() error { _, err := h.mgr.Down(ctx, DownOptions{Name: "nobody"}); return err }},
		"rm, unknown":               {sandbox.ReasonNotFound, func() error { return h.mgr.Remove(ctx, "nobody", false) }},
		"inspect, unknown":          {sandbox.ReasonNotFound, func() error { _, err := h.mgr.Inspect(ctx, "nobody"); return err }},
		"dsn, unknown":              {sandbox.ReasonNotFound, func() error { _, err := h.mgr.DSN(ctx, DSNOptions{Name: "nobody"}); return err }},
		"exec, unknown":             {sandbox.ReasonNotFound, func() error { _, err := h.mgr.BuildExecEnv(ctx, "nobody", ""); return err }},
		"snap ls, unknown":          {sandbox.ReasonNotFound, func() error { _, err := h.mgr.SnapList(ctx, "nobody"); return err }},
		"snap rm, unknown snapshot": {sandbox.ReasonNotFound, func() error { return h.mgr.SnapRemove(ctx, "shop", "nothing") }},
		"snap restore, unknown snapshot": {sandbox.ReasonNotFound, func() error {
			_, err := h.mgr.SnapRestore(ctx, "shop", snapshot.RestoreOptions{Name: "nothing"})
			return err
		}},
		"dsn, stopped":        {sandbox.ReasonNotRunning, func() error { _, err := h.mgr.DSN(ctx, DSNOptions{Name: "stopped"}); return err }},
		"exec, stopped":       {sandbox.ReasonNotRunning, func() error { _, err := h.mgr.BuildExecEnv(ctx, "stopped", ""); return err }},
		"sql, stopped":        {sandbox.ReasonNotRunning, func() error { _, err := h.mgr.SQLClientCommand(ctx, "stopped", ""); return err }},
		"rm, running":         {sandbox.ReasonRunning, func() error { return h.mgr.Remove(ctx, "shop", false) }},
		"snap save, existing": {sandbox.ReasonExists, func() error { return save("clean") }},
		"load into existing":  {sandbox.ReasonExists, func() error { return up(UpOptions{Name: "shop", FromDump: dump}) }},
		"load, error in dump": {sandbox.ReasonLoadFailed, func() error {
			h.mgr.Loader = loadFunc(func(loader.ClientLoadRequest) error { return errors.New("syntax error") })
			return up(UpOptions{Name: "bad", FromDump: dump})
		}},
		"canceled": {sandbox.ReasonCanceled, func() error { _, err := h.mgr.Up(canceled, UpOptions{Name: "late"}); return err }},
	} {
		if err := tc.do(); err == nil || sandbox.ReasonOf(err) != tc.want {
			t.Errorf("%s: reason %q, want %q (%v)", name, sandbox.ReasonOf(err), tc.want, err)
		}
	}
}
