package dbbox

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/standin"
)

func unusedPort(t *testing.T) int {
	t.Helper()
	free, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = free.Close() }()
	return free.Addr().(*net.TCPAddr).Port
}

// Negative numbers and "default" are only for callers. Inside they have other names.
func TestOptionsThatSwitchASettingBack(t *testing.T) {
	got := UpOptions{Port: -1, TTL: -1, IdleTTL: -time.Hour, SQLMode: "default"}.internal()
	if got.Port != 0 || !got.PortGiven || got.TTL != "0s" || got.IdleTTL != "0s" || got.SQLMode != "" || !got.SQLModeGiven {
		t.Errorf("got %+v", got)
	}
	got = UpOptions{Port: 3307, TTL: time.Hour, SQLMode: "ANSI"}.internal()
	if got.Port != 3307 || got.TTL != "1h0m0s" || got.IdleTTL != "" || got.SQLMode != "ANSI" {
		t.Errorf("got %+v", got)
	}
}

func TestUpAfterAPortThatWasTaken(t *testing.T) {
	m := newTestManager(t, Options{})
	ctx := context.Background()
	opts := UpOptions{Name: "shop", Engine: "mariadb@11.8", EngineDir: standin.Engine(t), Port: -1, SQLMode: "default", TTL: -1}
	first, err := m.Up(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Remove(ctx, "shop", RemoveOptions{Force: true}) })
	stop := func() {
		t.Helper()
		if err := m.Down(ctx, "shop", DownOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	stop()

	// The tests of other packages run at the same time and take ports like that of
	// the first start.
	path := filepath.Join(filepath.Dir(first.DataDir), "instance.json")
	inst, err := sandbox.ReadInstance(path)
	if err != nil {
		t.Fatal(err)
	}
	inst.LastPort = unusedPort(t)
	if err := sandbox.WriteInstance(path, inst); err != nil {
		t.Fatal(err)
	}

	other, err := net.Listen("tcp4", "127.0.0.1:0") // another program
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	taken := other.Addr().(*net.TCPAddr)
	_, err = m.Up(ctx, UpOptions{Name: "shop", Port: taken.Port})
	wantReason(t, "a port that is taken", err, ReasonPortInUse)
	if err == nil || !strings.Contains(err.Error(), strings.Replace(taken.String(), "127.0.0.1:", "port ", 1)+" on 127.0.0.1 is in use") || !strings.Contains(err.Error(), "--port 0") {
		t.Errorf("Up = %v", err)
	}
	again, err := m.Up(ctx, UpOptions{Name: "shop"})
	if err != nil || again.Port != inst.LastPort {
		t.Errorf("Up afterwards: port %d, %v, want %d", again.Port, err, inst.LastPort)
	}
	stop()

	// A fixed port that is taken later.
	fixed := unusedPort(t)
	if res, err := m.Up(ctx, UpOptions{Name: "shop", Port: fixed}); err != nil || res.Port != fixed {
		t.Fatalf("Up: port %d, %v, want %d", res.Port, err, fixed)
	}
	stop()
	if res, err := m.Up(ctx, UpOptions{Name: "shop", Port: -1}); err != nil || res.Port == fixed || len(res.Warnings) > 0 {
		t.Errorf("Up with Port -1: port %d, %q, %v", res.Port, res.Warnings, err)
	}
}
