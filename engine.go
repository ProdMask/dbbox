package dbbox

import (
	"context"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox/manager"
)

// Engine is a database server in the cache folder.
type Engine struct {
	Name    string `json:"engine"` // mysql or mariadb
	Version string `json:"version"`
	Dir     string `json:"engine_dir"`
}

// EngineInstall downloads a server, such as mysql@8.4, so that Up finds it later
// without a network. If it is already there, EngineInstall checks its files.
func (m *Manager) EngineInstall(ctx context.Context, engine string) (Engine, error) {
	if err := m.check(ctx); err != nil {
		return Engine{}, err
	}
	res, err := m.m.EngineInstall(ctx, engine)
	if err != nil {
		return Engine{}, publicError(ctx, err)
	}
	return Engine{Name: res.Spec.Family, Version: res.Spec.Version, Dir: res.BaseDir}, nil
}

// EngineList returns the servers that were downloaded completely.
func (m *Manager) EngineList(ctx context.Context) ([]Engine, error) {
	if err := m.check(ctx); err != nil {
		return nil, err
	}
	items, err := m.m.EngineList()
	if err != nil {
		return nil, publicError(ctx, err)
	}
	out := make([]Engine, 0, len(items))
	for _, item := range items {
		if item.Verified {
			out = append(out, Engine{Name: item.Family, Version: item.Version, Dir: item.BaseDir})
		}
	}
	return out, nil
}

// EngineRemoveOptions configures EngineRemove.
type EngineRemoveOptions struct {
	// Force removes a server although sandboxes in the state folder need it.
	Force bool
}

// EngineRemove deletes downloaded servers. mysql@8.4 means all 8.4 versions.
func (m *Manager) EngineRemove(ctx context.Context, engine string, opts EngineRemoveOptions) error {
	if err := m.check(ctx); err != nil {
		return err
	}
	_, err := m.m.EngineRemove(ctx, engine, manager.EngineRemoveOptions{Force: opts.Force})
	return publicError(ctx, err)
}

// PruneOptions configures Prune.
type PruneOptions struct {
	// OlderThan also removes sandboxes that are stopped and were not used for this
	// time. With 0 no sandbox with a name is removed.
	OlderThan time.Duration
	// Force lets OlderThan remove sandboxes that have snapshots.
	Force bool
	// DryRun only returns what would be done.
	DryRun bool
}

// PruneAction is what Prune did with an item, or would do in a dry run.
type PruneAction string

const (
	PruneRemove PruneAction = "remove"
	PruneRepair PruneAction = "repair" // after a snapshot command that was interrupted
	PruneStop   PruneAction = "stop"   // a server that nobody watches any more
	PruneKeep   PruneAction = "keep"
	PruneFailed PruneAction = "failed"
)

// PruneItem is one thing that Prune has looked at. As JSON it has the names of
// "prune --json", but no age.
type PruneItem struct {
	Action PruneAction   `json:"action"`
	Name   string        `json:"name"` // of the sandbox, or of the file or folder
	Path   string        `json:"path,omitempty"`
	Reason string        `json:"reason"` // why, for people
	Age    time.Duration `json:"-"`      // since it was used
	Bytes  int64         `json:"bytes"`
}

// Prune deletes what killed programs have left behind, such as sandboxes of Run
// and half downloads. It goes on after a failure; then it returns the items and
// an error.
func (m *Manager) Prune(ctx context.Context, opts PruneOptions) ([]PruneItem, error) {
	if err := m.check(ctx); err != nil {
		return nil, err
	}
	res, err := m.m.Prune(ctx, manager.PruneOptions{OlderThan: opts.OlderThan, Force: opts.Force, DryRun: opts.DryRun})
	out := make([]PruneItem, 0, len(res.Items))
	for _, item := range res.Items {
		out = append(out, PruneItem{
			Action: PruneAction(item.Action),
			Name:   item.Name,
			Path:   item.Path,
			Reason: item.Reason,
			Age:    time.Duration(item.AgeSeconds) * time.Second,
			Bytes:  item.Bytes,
		})
	}
	return out, publicError(ctx, err)
}
