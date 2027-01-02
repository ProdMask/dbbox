package manager

import (
	"context"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
)

// Who has the password of an account that can write can change everything. The text of
// a LoadGate or "empty" would not be true any more.
func TestConnectionStringWithPasswordMarksTheSandbox(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)
	res, err := h.mgr.Up(ctx, UpOptions{Name: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		before, after sandbox.Provenance
		opts          DSNOptions
	}{
		{"checked by app", "checked by app", DSNOptions{}},
		{"checked by app", "checked by app", DSNOptions{Role: sandbox.RoleAdmin, Format: "json"}},
		{"checked by app", "checked by app", DSNOptions{Role: sandbox.RoleRO, WithPassword: true}},
		{"checked by app", sandbox.ProvenanceModified, DSNOptions{WithPassword: true}},
		{"checked by app", sandbox.ProvenanceModified, DSNOptions{Role: sandbox.RoleAdmin, Format: "env", WithPassword: true}},
		{sandbox.ProvenanceEmpty, sandbox.ProvenanceModified, DSNOptions{Role: sandbox.RoleRW, WithPassword: true}},
		{sandbox.ProvenanceUnverifiedLocal, sandbox.ProvenanceUnverifiedLocal, DSNOptions{WithPassword: true}},
	} {
		if err := h.mgr.finishLoad(ctx, res.Instance.ID, tc.before, nil); err != nil {
			t.Fatal(err)
		}
		tc.opts.Name = "shop"
		if _, err := h.mgr.DSN(ctx, tc.opts); err != nil {
			t.Fatal(err)
		}
		if got := storedInstance(t, h, res.Instance.ID).Provenance; got != tc.after {
			t.Errorf("%+v: provenance %q, want %q", tc.opts, got, tc.after)
		}
	}
}

// A snapshot command can hold the lock for minutes.
func TestConnectionStringDoesNotWaitWithoutNeed(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)
	res, err := h.mgr.Up(ctx, UpOptions{Name: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []sandbox.Provenance{sandbox.ProvenanceModified, sandbox.ProvenanceUnverifiedLocal} {
		if err := h.mgr.finishLoad(ctx, res.Instance.ID, p, nil); err != nil {
			t.Fatal(err)
		}
		lock, err := flock.Acquire(ctx, h.mgr.Layout.InstanceLockPath(res.Instance.ID))
		if err != nil {
			t.Fatal(err)
		}
		short, cancel := context.WithTimeout(ctx, 2*time.Second)
		if _, err := h.mgr.DSN(short, DSNOptions{Name: "shop", WithPassword: true}); err != nil {
			t.Errorf("%s: %v", p, err)
		}
		cancel()
		_ = lock.Release()
	}
}
