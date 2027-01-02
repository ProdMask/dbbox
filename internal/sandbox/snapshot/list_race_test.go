package snapshot

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestListWhileSnapshotIsRemoved(t *testing.T) {
	instDir := t.TempDir()
	snaps := filepath.Join(instDir, "snapshots")
	hidden, visible := filepath.Join(snaps, ".hidden"), filepath.Join(snaps, "clean")
	if err := os.MkdirAll(hidden, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.WriteSnapshotMeta(filepath.Join(hidden, "snapshot.json"), sandbox.SnapshotMeta{Name: "clean"}); err != nil {
		t.Fatal(err)
	}

	stop := time.Now().Add(700 * time.Millisecond)
	moved := make(chan error, 1)
	go func() {
		for time.Now().Before(stop) {
			for _, step := range [][2]string{{hidden, visible}, {visible, hidden}} {
				if err := sandbox.RenameWithRetry(step[0], step[1]); err != nil {
					moved <- err
					return
				}
				time.Sleep(time.Millisecond)
			}
		}
		moved <- nil
	}()
	for time.Now().Before(stop) {
		if _, err := List(instDir); err != nil {
			t.Errorf("List while the snapshot comes and goes: %v", err)
			break
		}
	}
	if err := <-moved; err != nil {
		t.Fatal(err)
	}
}
