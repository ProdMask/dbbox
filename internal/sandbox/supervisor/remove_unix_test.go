//go:build unix

package supervisor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// Once the folder is renamed the sandbox is gone. Files that can't be deleted
// are a warning, and the trash folder stays for prune.
func TestRemoveInstanceWarnsAboutLeftovers(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may delete everything")
	}
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "box", nil)
	stuck := filepath.Join(fix.layout.DataDir(inst.ID), "stuck")
	if err := os.MkdirAll(filepath.Join(stuck, "file"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stuck, 0o500); err != nil {
		t.Fatal(err)
	}

	warning, err := RemoveInstance(context.Background(), fix.layout, inst.ID, lockInstance(t, fix.layout, inst.ID))
	if err != nil || warning == "" {
		t.Fatalf("RemoveInstance = %q, %v, want a warning", warning, err)
	}
	trash, err := filepath.Glob(filepath.Join(fix.layout.StateDir, "i", TrashPrefix+inst.ID+"-*"))
	if err != nil || len(trash) != 1 {
		t.Fatalf("trash = %v, %v", trash, err)
	}
	_ = os.Chmod(filepath.Join(trash[0], "data", "stuck"), 0o700)
	if err := RemoveTrash(trash[0]); err != nil {
		t.Error(err)
	}
}

// A server that was killed together with its supervisor leaves its socket files. Those
// of a copied state folder have the same ID and belong to another server.
func TestRemoveInstanceDeletesItsSocketFiles(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "shop", nil)
	sock, err := fix.layout.SocketPath(inst.ID)
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := fix.layout.ControlSocketPath(inst.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The sandbox was started when the runtime folder was another one.
	before := fix.layout
	before.RuntimeDir = t.TempDir()
	oldSock, err := before.SocketPath(inst.ID)
	if err != nil {
		t.Fatal(err)
	}
	copied := fix.layout
	copied.StateDir = filepath.Join(t.TempDir(), "copy")
	foreign, err := copied.SocketPath(inst.ID)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{ // stays or not
		sock: false, sock + ".lock": false, ctrl: false, oldSock: false,
		foreign: true, filepath.Join(filepath.Dir(sock), inst.ID+".sock"): true, filepath.Join(filepath.Dir(sock), "zzzz2222-00000000.sock"): true,
	}
	for path := range files {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rt := sandbox.RuntimeState{State: sandbox.StateRunning, Socket: oldSock, ControlNetwork: "unix", ControlEndpoint: foreign}
	if err := sandbox.WriteRuntimeState(fix.layout.RuntimeJSONPath(inst.ID), rt); err != nil {
		t.Fatal(err)
	}

	if warning, err := RemoveInstance(context.Background(), fix.layout, inst.ID, lockInstance(t, fix.layout, inst.ID)); err != nil || warning != "" {
		t.Fatalf("RemoveInstance = %q, %v", warning, err)
	}
	for path, stays := range files {
		if _, err := os.Stat(path); (err == nil) != stays || (err != nil && !errors.Is(err, os.ErrNotExist)) {
			t.Errorf("%s: %v, want it to stay: %t", strings.TrimPrefix(path, fix.layout.RuntimeDir), err, stays)
		}
	}
}
