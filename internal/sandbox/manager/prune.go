package manager

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/port"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
	"github.com/ProdMask/dbbox/internal/sandbox/snapshot"
	"github.com/ProdMask/dbbox/internal/sandbox/supervisor"
)

// startingGrace is how long an ephemeral instance without runtime.json is taken
// for one that is just being started.
const startingGrace = time.Hour

var (
	// Folders in snapshots/ while a snapshot is saved, replaced or removed.
	snapshotStaging = regexp.MustCompile(`^\.(tmp|old|del)-[0-9a-f]{12}$`)
	// State files that were being written, and engines that were being unpacked.
	unfinished = regexp.MustCompile(`^(.+)\.tmp-[0-9a-f]{12}$`)
)

// PruneOptions configures Manager.Prune.
type PruneOptions struct {
	// OlderThan also removes named sandboxes that are stopped and have not been
	// used for that long. With zero no named sandbox is ever removed.
	OlderThan time.Duration
	// Force lets OlderThan remove sandboxes that have snapshots, too.
	Force  bool
	DryRun bool
}

// PruneAction is what Prune did with an item, or would do in a dry run.
type PruneAction string

const (
	PruneRemove PruneAction = "remove"
	PruneRepair PruneAction = "repair"
	PruneStop   PruneAction = "stop"
	PruneKeep   PruneAction = "keep"
	PruneFailed PruneAction = "failed"
)

// PruneItem is one thing that Prune looked at and removed, repaired, stopped or
// left alone.
type PruneItem struct {
	Action PruneAction `json:"action"`
	// Name is the sandbox name, or the file name of something without one.
	Name       string `json:"name"`
	Path       string `json:"path,omitempty"`
	Reason     string `json:"reason"`
	AgeSeconds int64  `json:"age_seconds"`
	Bytes      int64  `json:"bytes"`
}

// PruneResult summarizes garbage-collection actions performed (or planned in
// DryRun mode) by Manager.Prune.
type PruneResult struct {
	DryRun              bool        `json:"dry_run"`
	Items               []PruneItem `json:"items,omitempty"`
	ReconciledIntents   []string    `json:"reconciled_intents,omitempty"`
	StoppedOrphans      []string    `json:"stopped_orphans,omitempty"`
	CleanedOrphanDirs   []string    `json:"cleaned_orphan_dirs,omitempty"`
	RemovedInstances    []string    `json:"removed_instances,omitempty"`
	SkippedLocked       []string    `json:"skipped_locked,omitempty"`
	PrunedDanglingNames []string    `json:"pruned_dangling_names,omitempty"`
	PrunedPortCount     int         `json:"pruned_port_count,omitempty"`
}

// Prune removes what interrupted commands left behind: restores, staging and
// trash folders, dead ephemeral instances, folders without instance.json,
// half-unpacked engines, partial downloads older than a day, names and ports of
// instances that are gone. It stops
// servers whose supervisor is dead. Named sandboxes are only removed with
// OlderThan. It goes on after a failure and returns an error at the end.
func (m *Manager) Prune(ctx context.Context, opts PruneOptions) (PruneResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.OlderThan < 0 {
		return PruneResult{}, sandbox.NewExitError(sandbox.ExitUsage, "prune --older-than must be positive", nil)
	}
	p := &pruner{m: m, ctx: ctx, opts: opts, names: map[string]string{}, res: PruneResult{DryRun: opts.DryRun}}

	root := filepath.Join(m.Layout.StateDir, "i")
	entries, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return p.res, sandbox.NewExitError(sandbox.ExitRuntime, "list sandbox directories for prune", err)
	}
	// Without the names nothing tells which folders belong to named sandboxes. They
	// are read after the folders: a new folder gets its name at once.
	reg, err := m.readNamesTier1(ctx)
	if err != nil {
		return p.res, err
	}
	for name, id := range reg.Names {
		p.names[id] = name
	}

	for _, de := range entries {
		if err := ctx.Err(); err != nil {
			return p.res, err
		}
		path := filepath.Join(root, de.Name())
		switch {
		case de.IsDir() && isValidInstanceID(de.Name()):
			p.instance(de.Name())
		case strings.HasPrefix(de.Name(), supervisor.TrashPrefix):
			p.removeLeftover(de.Name(), path, "left by an interrupted removal", func() error { return supervisor.RemoveTrash(path) })
		default:
			p.keep(de.Name(), path, "does not belong to a sandbox")
		}
	}
	p.unfinishedEngines()
	p.engineLeftovers()
	// All Tier 2 locks are released: sweep names.json and ports.json under Tier 1.
	if err := p.registries(); err != nil {
		return p.res, err
	}
	if p.failed > 0 {
		return p.res, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("prune failed for %d item(s)", p.failed), nil)
	}
	return p.res, nil
}

type pruner struct {
	m      *Manager
	ctx    context.Context
	opts   PruneOptions
	names  map[string]string // instance ID to registered name
	res    PruneResult
	failed int
}

// act notes an item and, unless this is a dry run, carries it out. It reports
// whether that worked.
func (p *pruner) act(action PruneAction, name, path, reason string, age time.Duration, do func() error) bool {
	item := PruneItem{
		Action:     action,
		Name:       name,
		Path:       path,
		Reason:     reason,
		AgeSeconds: max(0, int64(age/time.Second)),
		Bytes:      pathSize(path),
	}
	if do != nil && !p.opts.DryRun {
		if err := do(); err != nil {
			p.failed++
			item.Action = PruneFailed
			item.Reason = fmt.Sprintf("%s: %v", reason, err)
		}
	}
	p.res.Items = append(p.res.Items, item)
	return item.Action != PruneFailed
}

func (p *pruner) keep(name, path, reason string) {
	p.act(PruneKeep, name, path, reason, p.fileAge(path), nil)
}

func (p *pruner) removeLeftover(name, path, reason string, do func() error) {
	if p.act(PruneRemove, name, path, reason, p.fileAge(path), do) {
		p.res.CleanedOrphanDirs = append(p.res.CleanedOrphanDirs, path)
	}
}

func (p *pruner) removeInstance(id, label, reason string, age time.Duration, ilock *flock.FileLock) {
	if p.act(PruneRemove, label, p.m.Layout.InstanceDir(id), reason, age, func() error { return p.m.removeInstance(p.ctx, id, ilock) }) {
		p.res.RemovedInstances = append(p.res.RemovedInstances, label)
	}
}

func (p *pruner) fileAge(path string) time.Duration {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0
	}
	return p.m.now().Sub(fi.ModTime())
}

// instance handles the folder of one instance under its Tier 2 lock.
func (p *pruner) instance(id string) {
	layout := p.m.Layout
	instDir := layout.InstanceDir(id)
	name := p.names[id]
	label := firstNonEmpty(name, id)

	// Non-blocking: a held lock means that another command is at work.
	ilock, ok, err := flock.TryAcquire(layout.InstanceLockPath(id))
	if err != nil {
		p.act(PruneFailed, label, instDir, fmt.Sprintf("lock sandbox: %v", err), p.fileAge(instDir), nil)
		p.failed++
		return
	}
	if !ok {
		p.res.SkippedLocked = append(p.res.SkippedLocked, label)
		return
	}
	_ = ilock.WriteHolderInfo(os.Getpid())
	defer func() { _ = ilock.Release() }()
	if !fileExists(instDir) {
		return // Removed by another command meanwhile.
	}

	inst, err := sandbox.LoadInstance(layout, id)
	switch {
	case errors.Is(err, os.ErrNotExist) && name != "" && fileExists(layout.RuntimeJSONPath(id)):
		p.keep(label, instDir, fmt.Sprintf("instance.json is missing; repair it, or remove the sandbox with 'rm %s --force'", name))
		return
	case errors.Is(err, os.ErrNotExist):
		p.removeInstance(id, label, "instance.json is missing and no command uses the folder", p.fileAge(instDir), ilock)
		return
	case err != nil:
		p.keep(label, instDir, err.Error())
		return
	}
	label = firstNonEmpty(name, inst.Name, id)

	rt, err := p.m.Supervisor.Status(p.ctx, inst)
	if err != nil {
		p.keep(label, instDir, err.Error())
		return
	}
	switch {
	case name != "":
		p.named(inst, name, rt, ilock)
	case inst.Ephemeral:
		p.ephemeral(inst, label, rt, ilock)
	default:
		p.keep(label, instDir, fmt.Sprintf("its name is not in names.json; add %q: %q there to use it again, or delete the folder yourself", inst.Name, id))
	}
}

func (p *pruner) supervisorRunning(id string, rt sandbox.RuntimeState) bool {
	return procinfo.Running(rt.SupervisorPID, rt.SupervisorStartID, p.m.Layout.DataDir(id))
}

// ephemeral removes what a killed "run" left behind, whatever its age.
func (p *pruner) ephemeral(inst sandbox.Instance, label string, rt sandbox.RuntimeState, ilock *flock.FileLock) {
	instDir := p.m.Layout.InstanceDir(inst.ID)
	age := p.fileAge(instDir)
	if !fileExists(p.m.Layout.RuntimeJSONPath(inst.ID)) {
		if age < startingGrace {
			p.keep(label, instDir, "without runtime.json, it may be starting")
			return
		}
		p.removeInstance(inst.ID, label, "ephemeral sandbox that never started", age, ilock)
		return
	}
	if p.supervisorRunning(inst.ID, rt) {
		return
	}
	if rt.State == sandbox.StateRunning && !p.stopOrphan(inst, label) {
		return
	}
	p.removeInstance(inst.ID, label, "ephemeral sandbox whose command is gone", age, ilock)
}

// stopOrphan stops a server whose supervisor is dead.
func (p *pruner) stopOrphan(inst sandbox.Instance, label string) bool {
	instDir := p.m.Layout.InstanceDir(inst.ID)
	ok := p.act(PruneStop, label, instDir, "the server runs, but its supervisor is gone", p.fileAge(instDir), func() error {
		return p.m.Supervisor.Stop(p.ctx, inst, supervisor.StopOpts{Fast: true, Delete: inst.Ephemeral})
	})
	if ok {
		p.res.StoppedOrphans = append(p.res.StoppedOrphans, label)
	}
	return ok
}

// named cleans up inside a named sandbox and removes it if OlderThan says so.
func (p *pruner) named(inst sandbox.Instance, name string, rt sandbox.RuntimeState, ilock *flock.FileLock) {
	layout := p.m.Layout
	instDir := layout.InstanceDir(inst.ID)

	intentPath := layout.RestoreIntentPath(inst.ID)
	if fileExists(intentPath) {
		ok := p.act(PruneRepair, name, intentPath, "interrupted snapshot restore", p.fileAge(intentPath), func() error { return p.m.reconcileIntent(instDir) })
		if !ok {
			return
		}
		p.res.ReconciledIntents = append(p.res.ReconciledIntents, inst.ID)
	}
	// The journal tells which data folders are still needed.
	if !fileExists(intentPath) {
		p.leftovers(inst.ID)
	}

	if rt.State == sandbox.StateRunning {
		if rt.SupervisorPID > 0 && !p.supervisorRunning(inst.ID, rt) && p.stopOrphan(inst, name) && !p.opts.DryRun {
			_ = ilock.Release()
			_ = p.m.Supervisor.ReleasePort(p.ctx, rt.Port, inst.ID)
		}
		return
	}

	lastUsed := instanceLastActivity(inst, rt)
	age := p.m.now().Sub(lastUsed)
	if p.opts.OlderThan == 0 || lastUsed.IsZero() || age < p.opts.OlderThan {
		return
	}
	keep := func(reason string) { p.act(PruneKeep, name, instDir, reason, age, nil) }
	if rt.State == sandbox.StateCrashed && rt.StoppedAt.IsZero() {
		keep(fmt.Sprintf("it was running when the computer or the server went down, so its last use is unknown; remove it with 'rm %s'", name))
		return
	}
	snaps, err := p.m.Snapshotter.List(instDir)
	if err != nil {
		keep(err.Error())
		return
	}
	if len(snaps) > 0 && !p.opts.Force {
		keep(fmt.Sprintf("it has %d snapshot(s), pass --force to remove it with them", len(snaps)))
		return
	}
	p.removeInstance(inst.ID, name, "stopped and not used for longer than --older-than", age, ilock)
}

// leftovers removes staging folders and half-written state files of an instance.
// The caller holds its lock, and there is no restore journal.
func (p *pruner) leftovers(id string) {
	instDir := p.m.Layout.InstanceDir(id)
	entries, _ := os.ReadDir(instDir)
	for _, de := range entries {
		path := filepath.Join(instDir, de.Name())
		removeAll := func() error { return sandbox.RemoveAllWithRetry(path) }
		switch {
		case de.IsDir() && strings.HasPrefix(de.Name(), "data.next-"):
			p.removeLeftover(de.Name(), path, "unfinished copy of an interrupted restore", removeAll)
		case de.IsDir() && strings.HasPrefix(de.Name(), "data.prev-"):
			if fileExists(p.m.Layout.DataDir(id)) {
				p.removeLeftover(de.Name(), path, "old data of a finished restore", removeAll)
			} else {
				p.keep(de.Name(), path, "the sandbox has no other data folder")
			}
		case de.Type().IsRegular() && unfinished.MatchString(de.Name()):
			p.removeLeftover(de.Name(), path, "half-written state file", removeAll)
		}
	}

	snapsDir := p.m.Layout.SnapshotsDir(id)
	entries, _ = os.ReadDir(snapsDir)
	for _, de := range entries {
		match := snapshotStaging.FindStringSubmatch(de.Name())
		if match == nil || !de.IsDir() {
			continue
		}
		path := filepath.Join(snapsDir, de.Name())
		if match[1] == "old" {
			meta, err := sandbox.ReadSnapshotMeta(filepath.Join(path, "snapshot.json"))
			if err == nil {
				err = sandbox.ValidateSnapshotName(meta.Name)
			}
			if err != nil {
				p.keep(de.Name(), path, fmt.Sprintf("it may be the only copy of a snapshot that was being replaced: %v", err))
				continue
			}
			if !fileExists(filepath.Join(snapsDir, meta.Name)) {
				p.act(PruneRepair, meta.Name, path, "snapshot that was being replaced gets its name back", p.fileAge(path), func() error { return snapshot.RecoverReplaced(instDir) })
				continue
			}
		}
		p.removeLeftover(de.Name(), path, "left by an interrupted snapshot command", func() error { return sandbox.RemoveAllWithRetry(path) })
	}
}

// unfinishedEngines removes engines whose installation was interrupted.
func (p *pruner) unfinishedEngines() {
	entries, _ := os.ReadDir(p.m.Layout.EnginesDir())
	for _, de := range entries {
		match := unfinished.FindStringSubmatch(de.Name())
		if match == nil || !de.IsDir() {
			continue
		}
		lock, ok, err := flock.TryAcquire(p.m.Layout.EngineLockPath(match[1]))
		if err != nil || !ok {
			continue // An installation is running.
		}
		path := filepath.Join(p.m.Layout.EnginesDir(), de.Name())
		p.removeLeftover(de.Name(), path, "left by an interrupted engine installation", func() error { return sandbox.RemoveAllWithRetry(path) })
		_ = lock.Release()
	}
}

// registries removes names and port reservations of instances that are gone.
func (p *pruner) registries() error {
	layout := p.m.Layout
	glock, err := flock.Acquire(p.ctx, layout.GlobalLockPath())
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "acquire global lock for prune", err)
	}
	defer func() { _ = glock.Release() }()
	_ = glock.WriteHolderInfo(os.Getpid())

	p.res.PrunedDanglingNames, err = pruneDanglingNamesSafe(layout, p.opts.DryRun)
	if err != nil {
		return err
	}
	for _, name := range p.res.PrunedDanglingNames {
		p.act(PruneRemove, name, "", "name of a sandbox that is gone", 0, nil)
	}

	ports, err := sandbox.ReadPortsRegistry(layout.PortsPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if errors.Is(err, sandbox.ErrNewerState) {
		return err
	}
	// A damaged ports.json is replaced: it only caches what the port probe finds.
	damaged := err != nil
	p.res.PrunedPortCount = port.PruneDeadReservations(&ports, layout)
	if p.opts.DryRun || (p.res.PrunedPortCount == 0 && !damaged) {
		return nil
	}
	if err := sandbox.WritePortsRegistry(layout.PortsPath(), ports); err != nil {
		p.res.PrunedPortCount = 0
		p.m.warn(fmt.Sprintf("the ports of sandboxes that have ended stay reserved until the next start of a sandbox: %v", err))
	}
	return nil
}

// pruneDanglingNamesSafe inspects names.json under Tier 1 global.lock and
// identifies (and when !dryRun, removes) entries that point to no instance.
func pruneDanglingNamesSafe(layout sandbox.Layout, dryRun bool) ([]string, error) {
	reg, err := sandbox.ReadNamesRegistry(layout.NamesPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var dangling []string
	for name, id := range reg.Names {
		if isDangling(layout, id) {
			dangling = append(dangling, name)
		}
	}
	sort.Strings(dangling)
	if !dryRun && len(dangling) > 0 {
		for _, name := range dangling {
			delete(reg.Names, name)
		}
		if err := sandbox.WriteNamesRegistry(layout.NamesPath(), reg); err != nil {
			return nil, err
		}
	}
	return dangling, nil
}

func instanceLastActivity(inst sandbox.Instance, rt sandbox.RuntimeState) time.Time {
	var latest time.Time
	used := []time.Time{rt.StoppedAt, rt.StartedAt, inst.UpdatedAt, inst.CreatedAt}
	if rt.StopRequestedAt != nil {
		used = append(used, *rt.StopRequestedAt)
	}
	for _, ts := range used {
		if !ts.IsZero() && (latest.IsZero() || ts.After(latest)) {
			latest = ts
		}
	}
	return latest
}

func pathSize(path string) int64 {
	var total int64
	_ = filepath.WalkDir(path, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if fi, err := d.Info(); err == nil && fi.Mode().IsRegular() {
			total += fi.Size()
		}
		return nil
	})
	return total
}
