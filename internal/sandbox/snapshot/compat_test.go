package snapshot

import (
	"context"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestRestoreAfterThePatchVersionChanged(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		server string
		want   int
	}{
		{"8.4.14", sandbox.ExitOK},
		{"8.4.13.1", sandbox.ExitOK},
		{"8.4.100", sandbox.ExitOK},
		{"8.4.12", sandbox.ExitIntegrity},
		{"8.4.2", sandbox.ExitIntegrity},
		{"8.5.0", sandbox.ExitIntegrity},
		{"8.0.46", sandbox.ExitIntegrity},
	} {
		layout, inst, _ := setupTestInstance(t) // mysql 8.4.13
		mgr := &Manager{Layout: layout}
		if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "before"}); err != nil {
			t.Fatal(err)
		}
		inst.Version = tc.server
		if err := sandbox.WriteInstance(layout.InstanceJSONPath(inst.ID), inst); err != nil {
			t.Fatal(err)
		}
		_, err := mgr.Restore(ctx, inst, RestoreOptions{Name: "before"})
		if sandbox.ExitCode(err) != tc.want {
			t.Errorf("snapshot of 8.4.13 with server %s: %v", tc.server, err)
		}
	}
}

func TestCanUseData(t *testing.T) {
	for _, tc := range []struct {
		server, snapshot string
		want             bool
	}{
		{"8.4.13", "8.4.13", true},
		{"8.4.14", "8.4.13", true},
		{"8.4.12", "8.4.13", false},
		{"8.4.13", "8.0.46", false},
		{"8.0.46", "8.4.13", false},
		// A fourth number is a security update, the files stay the same.
		{"8.4.13", "8.4.13.1", true},
		{"8.4.13.1", "8.4.13.2", true},
		{"8.4.13.2", "8.4.13", true},
		{"8.4.12", "8.4.13.1", false},
	} {
		if got := canUseData(tc.server, tc.snapshot); got != tc.want {
			t.Errorf("server %s, snapshot of %s: %v, want %v", tc.server, tc.snapshot, got, tc.want)
		}
	}
}
