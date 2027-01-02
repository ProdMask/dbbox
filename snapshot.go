package dbbox

import (
	"context"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox/manager"
	"github.com/ProdMask/dbbox/internal/sandbox/snapshot"
)

// Snapshot describes a saved copy of the data of a sandbox.
type Snapshot struct {
	Name       string    `json:"name"`
	Note       string    `json:"note"`
	Engine     string    `json:"engine"`
	Version    string    `json:"version"`
	TotalBytes int64     `json:"total_bytes"`
	CreatedAt  time.Time `json:"created_at"`
}

func publicSnapshot(s manager.Snapshot) Snapshot {
	return Snapshot{
		Name:       s.Name,
		Note:       s.Note,
		Engine:     s.Engine,
		Version:    s.Version,
		TotalBytes: s.TotalBytes,
		CreatedAt:  s.CreatedAt,
	}
}

// SnapSaveOptions configures SnapSave.
type SnapSaveOptions struct {
	Note string
	// Force replaces a snapshot that has the same name.
	Force bool
}

// SnapSave saves the data of a sandbox under a name. A server that runs is stopped
// for that and started again, so open connections break.
func (m *Manager) SnapSave(ctx context.Context, name, snapshotName string, opts SnapSaveOptions) (Snapshot, error) {
	if err := m.check(ctx); err != nil {
		return Snapshot{}, err
	}
	res, err := m.m.SnapSave(ctx, name, snapshot.SaveOptions{Name: snapshotName, Note: opts.Note, Force: opts.Force})
	if err != nil {
		return Snapshot{}, publicError(ctx, err)
	}
	return publicSnapshot(manager.SnapshotOf(res.Meta)), nil
}

// SnapRestore replaces the data of the sandbox with that of a snapshot. A server
// that runs is stopped for that and started again, so open connections break.
func (m *Manager) SnapRestore(ctx context.Context, name, snapshotName string) error {
	if err := m.check(ctx); err != nil {
		return err
	}
	_, err := m.m.SnapRestore(ctx, name, snapshot.RestoreOptions{Name: snapshotName})
	return publicError(ctx, err)
}

// SnapList returns the snapshots of a sandbox.
func (m *Manager) SnapList(ctx context.Context, name string) ([]Snapshot, error) {
	if err := m.check(ctx); err != nil {
		return nil, err
	}
	metas, err := m.m.SnapList(ctx, name)
	if err != nil {
		return nil, publicError(ctx, err)
	}
	out := make([]Snapshot, 0, len(metas))
	for _, meta := range metas {
		out = append(out, publicSnapshot(manager.SnapshotOf(meta)))
	}
	return out, nil
}

// SnapRemove deletes a snapshot.
func (m *Manager) SnapRemove(ctx context.Context, name, snapshotName string) error {
	if err := m.check(ctx); err != nil {
		return err
	}
	return publicError(ctx, m.m.SnapRemove(ctx, name, snapshotName))
}
