package snapshot

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/flock"
)

func setupTestInstance(t *testing.T) (sandbox.Layout, sandbox.Instance, string) {
	t.Helper()
	root := t.TempDir()
	layout := sandbox.Layout{
		CacheDir:   filepath.Join(root, "cache"),
		StateDir:   filepath.Join(root, "s"),
		RuntimeDir: filepath.Join(root, "r"),
	}
	inst := sandbox.Instance{
		SchemaVersion: sandbox.StateSchemaVersion,
		ID:            "ab12cd34",
		Name:          "shop",
		Engine:        "mysql",
		Version:       "8.4.13",
		Database:      "app",
		LCTN:          1,
		RAM:           "64M",
		Timezone:      "+00:00",
		LastPort:      23142,
		Provenance:    sandbox.ProvenanceProdMaskMasked,
		OwnerID:       "0123456789abcdef0123456789abcdef",
		Bootstrapped:  true,
		CreatedAt:     time.Now().UTC().Add(-time.Minute),
		UpdatedAt:     time.Now().UTC().Add(-time.Minute),
	}
	instDir := layout.InstanceDir(inst.ID)
	dataDir := layout.DataDir(inst.ID)
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir datadir: %v", err)
	}
	if err := sandbox.WriteInstance(layout.InstanceJSONPath(inst.ID), inst); err != nil {
		t.Fatalf("write instance.json: %v", err)
	}
	populateSampleDataDir(t, dataDir)
	return layout, inst, instDir
}

func populateSampleDataDir(t *testing.T, dataDir string) {
	t.Helper()

	ibdata := bytes.Repeat([]byte("IBDATA1-HEADER-BLOCK-"), 4096) // > 64 KiB
	orders := bytes.Repeat([]byte("ORDERS-IBD-ROW-DATA-"), 2048)

	files := map[string][]byte{
		"ibdata1":                ibdata,
		"mysql.ibd":              []byte("mysql-system-tablespace-v1"),
		"aria_log_control":       []byte("aria-control-v1"),
		"ib_logfile0":            []byte("redo-log-0-v1"),
		"ib_logfile1":            []byte("redo-log-1-v1"),
		"#ib_16384_0.dblwr":      []byte("dblwr-0-v1"),
		"#ib_16384_1.dblwr":      []byte("dblwr-1-v1"),
		"#innodb_redo/#ib_redo0": []byte("innodb-redo-segment-0-v1"),
		"app/orders.ibd":         orders,
		"app/empty.dat":          {},
	}

	for rel, content := range files {
		full := filepath.Join(dataDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir %q: %v", rel, err)
		}
		if err := os.WriteFile(full, content, 0o600); err != nil {
			t.Fatalf("write %q: %v", rel, err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "#innodb_temp"), 0o700); err != nil {
		t.Fatalf("mkdir empty subdir: %v", err)
	}
}

func readTreeMap(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := make(map[string][]byte)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if path == root || d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = b
		return nil
	})
	if err != nil {
		t.Fatalf("walk %q: %v", root, err)
	}
	return out
}

func assertTreesEqual(t *testing.T, want, got map[string][]byte) {
	t.Helper()
	if len(want) != len(got) {
		t.Fatalf("file count mismatch: got %d, want %d", len(got), len(want))
	}
	for k, w := range want {
		g, ok := got[k]
		if !ok {
			t.Fatalf("missing file %q", k)
		}
		if !bytes.Equal(w, g) {
			t.Fatalf("content mismatch for %q (got %d bytes, want %d bytes)", k, len(g), len(w))
		}
	}
}

func TestPlatformConstants(t *testing.T) {
	if err := verifyPlatformConstants(); err != nil {
		t.Fatalf("platform constant verification failed: %v", err)
	}
}

func TestSaveMutateRestoreRoundTrip_LockReleasedBeforeRestart(t *testing.T) {
	ctx := context.Background()
	layout, inst, instDir := setupTestInstance(t)
	dataDir := layout.DataDir(inst.ID)
	lockPath := layout.InstanceLockPath(inst.ID)
	origTree := readTreeMap(t, dataDir)

	// Mark instance running on port 23142.
	rt := sandbox.RuntimeState{
		SchemaVersion: sandbox.StateSchemaVersion,
		State:         sandbox.StateRunning,
		Host:          "127.0.0.1",
		Port:          23142,
		DBPID:         99999,
		DataDir:       dataDir,
		StartedAt:     time.Now().UTC(),
	}
	if err := sandbox.WriteRuntimeState(layout.RuntimeJSONPath(inst.ID), rt); err != nil {
		t.Fatalf("write runtime.json: %v", err)
	}

	var (
		stopCalls    []bool
		restartPorts []int
	)
	mgr := &Manager{
		Layout: layout,
		Stop: func(ctx context.Context, got sandbox.Instance, fast bool) error {
			stopCalls = append(stopCalls, fast)
			// Stop MUST run while Tier 2 instance.lock is held by Save/Restore.
			probe, ok, err := flock.TryAcquire(lockPath)
			if err != nil {
				t.Errorf("TryAcquire inside Stop returned error: %v", err)
			}
			if ok {
				_ = probe.Release()
				t.Errorf("expected instance.lock to be held during Stop callback")
			}
			return nil
		},
		Restart: func(ctx context.Context, got sandbox.Instance, preferredPort int) (sandbox.RuntimeState, error) {
			restartPorts = append(restartPorts, preferredPort)
			// Restart MUST run strictly AFTER releasing instance.lock to prove zero self-deadlock.
			probe, ok, err := flock.TryAcquire(lockPath)
			if err != nil {
				t.Errorf("TryAcquire inside Restart returned error: %v", err)
			}
			if !ok {
				t.Errorf("DEADLOCK RISK: instance.lock is still held inside Restart callback")
			} else {
				_ = probe.Release()
			}
			restarted := sandbox.RuntimeState{
				SchemaVersion: sandbox.StateSchemaVersion,
				State:         sandbox.StateRunning,
				Host:          "127.0.0.1",
				Port:          preferredPort,
				DBPID:         100001,
				DataDir:       dataDir,
				StartedAt:     time.Now().UTC(),
			}
			if err := sandbox.WriteRuntimeState(layout.RuntimeJSONPath(got.ID), restarted); err != nil {
				return sandbox.RuntimeState{}, err
			}
			return restarted, nil
		},
	}

	// 1. Save snapshot while running (non-fast quiesce).
	saveRes, err := mgr.Save(ctx, inst, SaveOptions{
		Name:       "seeded",
		Note:       "initial masked seed",
		VerifyFull: true,
	})
	if err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	if !saveRes.WasRunning || !saveRes.Restarted {
		t.Fatalf("expected WasRunning=true and Restarted=true, got %+v", saveRes)
	}
	if len(stopCalls) != 1 || stopCalls[0] != false {
		t.Fatalf("expected Stop(fast=false) once during Save, got %v", stopCalls)
	}
	if len(restartPorts) != 1 || restartPorts[0] != 23142 {
		t.Fatalf("expected Restart with priorPort=23142 during Save, got %v", restartPorts)
	}
	if saveRes.Meta.FileCount != len(origTree) || !saveRes.Meta.FullHashed {
		t.Fatalf("unexpected manifest metadata: %+v", saveRes.Meta)
	}
	// Verify all critical metadata files have HeaderSHA256 and all files have FullSHA256.
	criticalChecked := 0
	for _, f := range saveRes.Meta.Files {
		if f.FullSHA256 == "" {
			t.Fatalf("expected FullSHA256 for %q", f.RelPath)
		}
		if isCriticalMetadataFile(f.RelPath) {
			if f.HeaderSHA256 == "" {
				t.Fatalf("expected HeaderSHA256 for critical file %q", f.RelPath)
			}
			criticalChecked++
		}
	}
	if criticalChecked != 8 {
		t.Fatalf("expected 8 critical metadata files hashed, got %d", criticalChecked)
	}

	// 2. Mutate live datadir and downgrade provenance.
	if err := os.WriteFile(filepath.Join(dataDir, "ibdata1"), []byte("MUTATED-IBDATA"), 0o600); err != nil {
		t.Fatalf("mutate ibdata1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "app", "orders.ibd"), []byte("MUTATED-ORDERS"), 0o600); err != nil {
		t.Fatalf("mutate orders.ibd: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "app", "extra.ibd"), []byte("EXTRA-TABLE"), 0o600); err != nil {
		t.Fatalf("write extra file: %v", err)
	}
	if err := os.Remove(filepath.Join(dataDir, "app", "empty.dat")); err != nil {
		t.Fatalf("remove empty.dat: %v", err)
	}
	inst.Provenance = sandbox.ProvenanceModified
	if err := sandbox.WriteInstance(layout.InstanceJSONPath(inst.ID), inst); err != nil {
		t.Fatalf("write mutated instance.json: %v", err)
	}

	// 3. Restore snapshot while running (fast=true stop, preserve port, restore provenance).
	restoreRes, err := mgr.Restore(ctx, inst, RestoreOptions{
		Name:       "seeded",
		VerifyFull: true,
	})
	if err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	if !restoreRes.WasRunning || !restoreRes.Restarted {
		t.Fatalf("expected WasRunning=true and Restarted=true, got %+v", restoreRes)
	}
	if len(stopCalls) != 2 || stopCalls[1] != true {
		t.Fatalf("expected Stop(fast=true) on Restore, got %v", stopCalls)
	}
	if len(restartPorts) != 2 || restartPorts[1] != 23142 {
		t.Fatalf("expected Restart with priorPort=23142 on Restore, got %v", restartPorts)
	}

	// 4. Verify restored bytes match original byte-for-byte.
	assertTreesEqual(t, origTree, readTreeMap(t, dataDir))

	// Verify instance.json updated ActiveSnapshot and Provenance.
	updatedInst, err := sandbox.ReadInstance(layout.InstanceJSONPath(inst.ID))
	if err != nil {
		t.Fatalf("read instance.json: %v", err)
	}
	if updatedInst.ActiveSnapshot != "seeded" {
		t.Fatalf("ActiveSnapshot = %q, want %q", updatedInst.ActiveSnapshot, "seeded")
	}
	if updatedInst.Provenance != sandbox.ProvenanceProdMaskMasked {
		t.Fatalf("Provenance = %q, want %q", updatedInst.Provenance, sandbox.ProvenanceProdMaskMasked)
	}

	// Verify zero leftover restore artifacts.
	entries, err := os.ReadDir(instDir)
	if err != nil {
		t.Fatalf("readdir instDir: %v", err)
	}
	for _, e := range entries {
		name := e.Name()
		if name == "restore.intent.json" || strings.HasPrefix(name, "data.prev-") || strings.HasPrefix(name, "data.next-") {
			t.Fatalf("unexpected leftover restore artifact: %s", name)
		}
	}
}

func TestCrashedInstance_RefusedOnSave_RecoveredOnRestore(t *testing.T) {
	ctx := context.Background()
	layout, inst, _ := setupTestInstance(t)
	dataDir := layout.DataDir(inst.ID)
	origTree := readTreeMap(t, dataDir)

	mgr := &Manager{Layout: layout}

	// Save a healthy snapshot while stopped.
	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "healthy"}); err != nil {
		t.Fatalf("initial Save failed: %v", err)
	}

	// Simulate crash state + corrupt live data.
	if err := os.WriteFile(filepath.Join(dataDir, "ibdata1"), []byte("CORRUPT-CRASHED-DATA"), 0o600); err != nil {
		t.Fatalf("corrupt live ibdata1: %v", err)
	}
	crashedRT := sandbox.RuntimeState{
		SchemaVersion:    sandbox.StateSchemaVersion,
		State:            sandbox.StateCrashed,
		Host:             "127.0.0.1",
		Port:             23142,
		DataDir:          dataDir,
		LastCrashSummary: "InnoDB assertion failure",
	}
	if err := sandbox.WriteRuntimeState(layout.RuntimeJSONPath(inst.ID), crashedRT); err != nil {
		t.Fatalf("write crashed runtime.json: %v", err)
	}

	// Save MUST refuse crashed instances with ExitRuntime (1).
	_, err := mgr.Save(ctx, inst, SaveOptions{Name: "bad-snap"})
	if err == nil {
		t.Fatalf("expected Save on crashed instance to fail")
	}
	if got := sandbox.ExitCode(err); got != sandbox.ExitRuntime {
		t.Fatalf("Save on crashed instance exit code = %d, want %d (%v)", got, sandbox.ExitRuntime, err)
	}

	// Restore MUST recover crashed instance cleanly without Stop/Restart.
	res, err := mgr.Restore(ctx, inst, RestoreOptions{Name: "healthy"})
	if err != nil {
		t.Fatalf("Restore on crashed instance failed: %v", err)
	}
	if res.WasRunning || res.Restarted {
		t.Fatalf("crashed restore should remain stopped, got %+v", res)
	}
	assertTreesEqual(t, origTree, readTreeMap(t, dataDir))

	// Runtime state must transition to stopped with crash summary cleared.
	rt, err := sandbox.ReadRuntimeState(layout.RuntimeJSONPath(inst.ID))
	if err != nil {
		t.Fatalf("read runtime.json: %v", err)
	}
	if rt.State != sandbox.StateStopped {
		t.Fatalf("runtime state after recovery = %q, want %q", rt.State, sandbox.StateStopped)
	}
	if rt.LastCrashSummary != "" {
		t.Fatalf("expected LastCrashSummary to be cleared, got %q", rt.LastCrashSummary)
	}

	// Saving again now succeeds.
	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "post-recovery"}); err != nil {
		t.Fatalf("Save after crash recovery failed: %v", err)
	}
}

func TestDuplicateSnapshotRefusedAndForceOverwrite(t *testing.T) {
	ctx := context.Background()
	layout, inst, _ := setupTestInstance(t)
	dataDir := layout.DataDir(inst.ID)
	mgr := &Manager{Layout: layout}

	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "v1", Note: "first"}); err != nil {
		t.Fatalf("first Save failed: %v", err)
	}

	// Duplicate save without --force must exit with ExitUsage (2).
	_, err := mgr.Save(ctx, inst, SaveOptions{Name: "v1", Note: "duplicate"})
	if err == nil {
		t.Fatalf("expected duplicate snapshot save to fail")
	}
	if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
		t.Fatalf("duplicate save exit code = %d, want %d (%v)", got, sandbox.ExitUsage, err)
	}

	// Mutate live data and overwrite atomically with Force: true.
	updatedOrders := []byte("UPDATED-ORDERS-V2")
	if err := os.WriteFile(filepath.Join(dataDir, "app", "orders.ibd"), updatedOrders, 0o600); err != nil {
		t.Fatalf("mutate orders: %v", err)
	}
	res, err := mgr.Save(ctx, inst, SaveOptions{Name: "v1", Note: "overwritten", Force: true})
	if err != nil {
		t.Fatalf("Force Save failed: %v", err)
	}
	if res.Meta.Note != "overwritten" {
		t.Fatalf("Note = %q, want %q", res.Meta.Note, "overwritten")
	}

	gotBytes, err := os.ReadFile(filepath.Join(layout.SnapshotDir(inst.ID, "v1"), "data", "app", "orders.ibd"))
	if err != nil {
		t.Fatalf("read overwritten snapshot file: %v", err)
	}
	if !bytes.Equal(gotBytes, updatedOrders) {
		t.Fatalf("overwritten snapshot content mismatch")
	}

	// Ensure no leftover .tmp-* or .old-* directories remain under snapshots/.
	entries, err := os.ReadDir(layout.SnapshotsDir(inst.ID))
	if err != nil {
		t.Fatalf("readdir snapshots: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") || strings.Contains(e.Name(), ".old-") {
			t.Fatalf("unexpected leftover staging dir: %s", e.Name())
		}
	}
}

func TestMidRestoreCrashAfterStep5a_ReconcileRollsBackZeroDataLoss(t *testing.T) {
	ctx := context.Background()
	layout, inst, instDir := setupTestInstance(t)
	dataDir := layout.DataDir(inst.ID)
	mgr := &Manager{Layout: layout}

	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "clean"}); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Mutate live data to v2 bytes that MUST NOT be lost if crash occurs after Step 5a.
	v2Marker := []byte("LIVE-V2-DATA-MUST-SURVIVE-STEP5A-CRASH")
	if err := os.WriteFile(filepath.Join(dataDir, "app", "orders.ibd"), v2Marker, 0o600); err != nil {
		t.Fatalf("mutate live orders: %v", err)
	}
	liveBeforeCrash := readTreeMap(t, dataDir)

	simCrash := errors.New("simulated SIGKILL between Step 5a and Step 5b")
	mgr.TestHookAfterStep5a = func() error { return simCrash }

	_, err := mgr.Restore(ctx, inst, RestoreOptions{Name: "clean"})
	if !errors.Is(err, simCrash) {
		t.Fatalf("expected simulated crash error, got: %v", err)
	}

	// Confirm post-5a crash state on disk: data/ absent, restore.intent.json + prev + next present.
	if _, serr := os.Lstat(dataDir); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected live data/ to be absent right after Step 5a crash, stat err=%v", serr)
	}
	intent, err := sandbox.ReadRestoreIntent(layout.RestoreIntentPath(inst.ID))
	if err != nil {
		t.Fatalf("expected restore.intent.json to exist after crash: %v", err)
	}
	if _, serr := os.Lstat(filepath.Join(instDir, intent.PrevDir)); serr != nil {
		t.Fatalf("expected prev dir %q to exist: %v", intent.PrevDir, serr)
	}
	if _, serr := os.Lstat(filepath.Join(instDir, intent.NextDir)); serr != nil {
		t.Fatalf("expected next dir %q to exist: %v", intent.NextDir, serr)
	}

	// Reconcile under instance.lock (simulating next command / prune / up).
	lock, err := flock.Acquire(ctx, layout.InstanceLockPath(inst.ID))
	if err != nil {
		t.Fatalf("acquire instance lock: %v", err)
	}
	err = ReconcileRestoreIntent(instDir)
	_ = lock.Release()
	if err != nil {
		t.Fatalf("ReconcileRestoreIntent failed: %v", err)
	}

	// Assert rollback restored live data with ZERO data loss and cleaned up intent/prev/next.
	assertTreesEqual(t, liveBeforeCrash, readTreeMap(t, dataDir))
	if _, serr := os.Lstat(layout.RestoreIntentPath(inst.ID)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected restore.intent.json removed, stat err=%v", serr)
	}
	if _, serr := os.Lstat(filepath.Join(instDir, intent.PrevDir)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected prev dir removed, stat err=%v", serr)
	}
	if _, serr := os.Lstat(filepath.Join(instDir, intent.NextDir)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected next dir removed, stat err=%v", serr)
	}
}

func TestMidRestoreCrashAfterStep5b_ReconcileCompletesForward(t *testing.T) {
	ctx := context.Background()
	layout, inst, instDir := setupTestInstance(t)
	dataDir := layout.DataDir(inst.ID)
	origTree := readTreeMap(t, dataDir)
	mgr := &Manager{Layout: layout}

	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "clean"}); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Mutate live data & mark instance modified before restore.
	if err := os.WriteFile(filepath.Join(dataDir, "app", "orders.ibd"), []byte("LIVE-MUTATED"), 0o600); err != nil {
		t.Fatalf("mutate orders: %v", err)
	}
	inst.Provenance = sandbox.ProvenanceModified
	inst.ActiveSnapshot = ""
	if err := sandbox.WriteInstance(layout.InstanceJSONPath(inst.ID), inst); err != nil {
		t.Fatalf("write instance.json: %v", err)
	}

	simCrash := errors.New("simulated SIGKILL between Step 5b and Step 5e")
	mgr.TestHookAfterStep5b = func() error { return simCrash }

	_, err := mgr.Restore(ctx, inst, RestoreOptions{Name: "clean"})
	if !errors.Is(err, simCrash) {
		t.Fatalf("expected simulated crash error, got: %v", err)
	}

	// Confirm post-5b state: data/ exists (committed!), prev exists, intent exists,
	// instance.json still has old values prior to Step 5c.
	intent, err := sandbox.ReadRestoreIntent(layout.RestoreIntentPath(inst.ID))
	if err != nil {
		t.Fatalf("expected restore.intent.json to exist: %v", err)
	}
	if _, serr := os.Lstat(filepath.Join(instDir, intent.PrevDir)); serr != nil {
		t.Fatalf("expected prev dir %q to exist before reconcile: %v", intent.PrevDir, serr)
	}
	preReconcileInst, err := sandbox.ReadInstance(layout.InstanceJSONPath(inst.ID))
	if err != nil {
		t.Fatalf("read instance.json: %v", err)
	}
	if preReconcileInst.ActiveSnapshot != "" {
		t.Fatalf("expected instance.json not yet updated before reconcile, got ActiveSnapshot=%q", preReconcileInst.ActiveSnapshot)
	}

	// Reconcile under instance.lock -> must complete forward, update instance.json,
	// delete restore.intent.json, and delete prev.
	lock, err := flock.Acquire(ctx, layout.InstanceLockPath(inst.ID))
	if err != nil {
		t.Fatalf("acquire instance lock: %v", err)
	}
	err = ReconcileRestoreIntent(instDir)
	_ = lock.Release()
	if err != nil {
		t.Fatalf("ReconcileRestoreIntent failed: %v", err)
	}

	assertTreesEqual(t, origTree, readTreeMap(t, dataDir))
	postInst, err := sandbox.ReadInstance(layout.InstanceJSONPath(inst.ID))
	if err != nil {
		t.Fatalf("read instance.json after reconcile: %v", err)
	}
	if postInst.ActiveSnapshot != "clean" {
		t.Fatalf("ActiveSnapshot after reconcile = %q, want %q", postInst.ActiveSnapshot, "clean")
	}
	if postInst.Provenance != sandbox.ProvenanceProdMaskMasked {
		t.Fatalf("Provenance after reconcile = %q, want %q", postInst.Provenance, sandbox.ProvenanceProdMaskMasked)
	}
	if _, serr := os.Lstat(layout.RestoreIntentPath(inst.ID)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected restore.intent.json removed, stat err=%v", serr)
	}
	if _, serr := os.Lstat(filepath.Join(instDir, intent.PrevDir)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected prev dir removed, stat err=%v", serr)
	}
}

func TestReconcileRestoreIntent_StaleNextWithoutPrev(t *testing.T) {
	layout, inst, instDir := setupTestInstance(t)
	dataDir := layout.DataDir(inst.ID)
	before := readTreeMap(t, dataDir)

	staleNext := filepath.Join(instDir, "data.next-stale123")
	if err := os.MkdirAll(staleNext, 0o700); err != nil {
		t.Fatalf("mkdir stale next: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staleNext, "junk"), []byte("junk"), 0o600); err != nil {
		t.Fatalf("write stale junk: %v", err)
	}
	intent := sandbox.RestoreIntent{
		SchemaVersion: sandbox.StateSchemaVersion,
		SnapshotName:  "old",
		PrevDir:       "data.prev-missing123",
		NextDir:       "data.next-stale123",
		Provenance:    sandbox.ProvenanceEmpty,
		CreatedAt:     time.Now().UTC(),
	}
	if err := sandbox.WriteRestoreIntent(layout.RestoreIntentPath(inst.ID), intent); err != nil {
		t.Fatalf("write restore.intent.json: %v", err)
	}

	if err := ReconcileRestoreIntent(instDir); err != nil {
		t.Fatalf("ReconcileRestoreIntent failed: %v", err)
	}
	assertTreesEqual(t, before, readTreeMap(t, dataDir))
	if _, err := os.Lstat(staleNext); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale next removed, err=%v", err)
	}
	if _, err := os.Lstat(layout.RestoreIntentPath(inst.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected restore.intent.json removed, err=%v", err)
	}
}

func TestIntegrityBitFlip_IBData1Header_Exits5_LiveDataUntouched(t *testing.T) {
	ctx := context.Background()
	layout, inst, _ := setupTestInstance(t)
	dataDir := layout.DataDir(inst.ID)

	stopCalled := false
	mgr := &Manager{
		Layout: layout,
		Stop: func(ctx context.Context, inst sandbox.Instance, fast bool) error {
			stopCalled = true
			return nil
		},
	}

	// Default save (VerifyFull: false) still hashes first 64 KiB of ibdata1.
	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "base", VerifyFull: false}); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Set live data sentinel and mark running to ensure Restore fails BEFORE stopping.
	liveSentinel := []byte("LIVE-DATA-MUST-REMAIN-UNTOUCHED")
	if err := os.WriteFile(filepath.Join(dataDir, "app", "orders.ibd"), liveSentinel, 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	if err := sandbox.WriteRuntimeState(layout.RuntimeJSONPath(inst.ID), sandbox.RuntimeState{
		SchemaVersion: sandbox.StateSchemaVersion,
		State:         sandbox.StateRunning,
		Port:          23142,
		DataDir:       dataDir,
	}); err != nil {
		t.Fatalf("write runtime.json: %v", err)
	}

	// Flip a single bit inside first 64 KiB of snapshot's ibdata1.
	snapIBData := filepath.Join(layout.SnapshotDir(inst.ID, "base"), "data", "ibdata1")
	raw, err := os.ReadFile(snapIBData)
	if err != nil {
		t.Fatalf("read snap ibdata1: %v", err)
	}
	raw[1024] ^= 0x01
	if err := os.WriteFile(snapIBData, raw, 0o600); err != nil {
		t.Fatalf("corrupt snap ibdata1: %v", err)
	}

	_, err = mgr.Restore(ctx, inst, RestoreOptions{Name: "base", VerifyFull: false})
	if err == nil {
		t.Fatalf("expected integrity failure on ibdata1 header bit-flip")
	}
	if got := sandbox.ExitCode(err); got != sandbox.ExitIntegrity {
		t.Fatalf("exit code = %d, want %d (%v)", got, sandbox.ExitIntegrity, err)
	}
	if stopCalled {
		t.Fatalf("Restore must fail integrity check BEFORE stopping daemon")
	}
	gotLive, err := os.ReadFile(filepath.Join(dataDir, "app", "orders.ibd"))
	if err != nil || !bytes.Equal(gotLive, liveSentinel) {
		t.Fatalf("live data/ was modified despite integrity failure")
	}
}

func TestIntegrityBitFlip_UserIBD_VerifyFull_Exits5_LiveDataUntouched(t *testing.T) {
	ctx := context.Background()
	layout, inst, _ := setupTestInstance(t)
	dataDir := layout.DataDir(inst.ID)
	mgr := &Manager{Layout: layout}

	// Save one non-full snapshot and one full-hashed snapshot.
	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "header-only", VerifyFull: false}); err != nil {
		t.Fatalf("Save header-only failed: %v", err)
	}
	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "full-snap", VerifyFull: true}); err != nil {
		t.Fatalf("Save full-snap failed: %v", err)
	}

	liveSentinel := []byte("LIVE-ORDERS-UNTOUCHED")
	if err := os.WriteFile(filepath.Join(dataDir, "app", "orders.ibd"), liveSentinel, 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	// Restoring header-only with --verify-full MUST fail with ExitIntegrity (5).
	_, err := mgr.Restore(ctx, inst, RestoreOptions{Name: "header-only", VerifyFull: true})
	if got := sandbox.ExitCode(err); got != sandbox.ExitIntegrity {
		t.Fatalf("verify-full on non-full snapshot exit code = %d, want %d (%v)", got, sandbox.ExitIntegrity, err)
	}

	// Flip 1 bit in user table app/orders.ibd inside full-snap.
	snapOrders := filepath.Join(layout.SnapshotDir(inst.ID, "full-snap"), "data", "app", "orders.ibd")
	raw, err := os.ReadFile(snapOrders)
	if err != nil {
		t.Fatalf("read snap orders.ibd: %v", err)
	}
	raw[len(raw)-17] ^= 0x80
	if err := os.WriteFile(snapOrders, raw, 0o600); err != nil {
		t.Fatalf("corrupt snap orders.ibd: %v", err)
	}

	_, err = mgr.Restore(ctx, inst, RestoreOptions{Name: "full-snap", VerifyFull: true})
	if err == nil {
		t.Fatalf("expected integrity failure on user app/orders.ibd bit-flip")
	}
	if got := sandbox.ExitCode(err); got != sandbox.ExitIntegrity {
		t.Fatalf("exit code = %d, want %d (%v)", got, sandbox.ExitIntegrity, err)
	}
	gotLive, err := os.ReadFile(filepath.Join(dataDir, "app", "orders.ibd"))
	if err != nil || !bytes.Equal(gotLive, liveSentinel) {
		t.Fatalf("live data/ was modified despite --verify-full integrity failure")
	}
}

func TestIntegrityManifest_ExtraAndMissingFiles_Exits5(t *testing.T) {
	ctx := context.Background()
	layout, inst, _ := setupTestInstance(t)
	mgr := &Manager{Layout: layout}

	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "inv"}); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	snapData := filepath.Join(layout.SnapshotDir(inst.ID, "inv"), "data")

	// Extra unexpected file -> ExitIntegrity (5).
	extraPath := filepath.Join(snapData, "app", "rogue.ibd")
	if err := os.WriteFile(extraPath, []byte("rogue"), 0o600); err != nil {
		t.Fatalf("write rogue file: %v", err)
	}
	_, err := mgr.Restore(ctx, inst, RestoreOptions{Name: "inv"})
	if got := sandbox.ExitCode(err); got != sandbox.ExitIntegrity {
		t.Fatalf("extra file exit code = %d, want %d (%v)", got, sandbox.ExitIntegrity, err)
	}
	_ = os.Remove(extraPath)

	// Missing file -> ExitIntegrity (5).
	if err := os.Remove(filepath.Join(snapData, "app", "orders.ibd")); err != nil {
		t.Fatalf("remove orders.ibd: %v", err)
	}
	_, err = mgr.Restore(ctx, inst, RestoreOptions{Name: "inv"})
	if got := sandbox.ExitCode(err); got != sandbox.ExitIntegrity {
		t.Fatalf("missing file exit code = %d, want %d (%v)", got, sandbox.ExitIntegrity, err)
	}
}

func TestIncompatibility_EngineVersionLCTN_Exits5_LiveDataUntouched(t *testing.T) {
	ctx := context.Background()
	layout, inst, _ := setupTestInstance(t)
	dataDir := layout.DataDir(inst.ID)

	stopCalled := false
	mgr := &Manager{
		Layout: layout,
		Stop: func(ctx context.Context, inst sandbox.Instance, fast bool) error {
			stopCalled = true
			return nil
		},
	}

	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "compat"}); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	liveSentinel := []byte("LIVE-UNTOUCHED-COMPAT")
	if err := os.WriteFile(filepath.Join(dataDir, "app", "orders.ibd"), liveSentinel, 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*sandbox.Instance)
	}{
		{
			name:   "engine mismatch",
			mutate: func(i *sandbox.Instance) { i.Engine = "mariadb" },
		},
		{
			name:   "version mismatch",
			mutate: func(i *sandbox.Instance) { i.Version = "8.4.14" },
		},
		{
			name:   "lctn mismatch",
			mutate: func(i *sandbox.Instance) { i.LCTN = 0 },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mod := inst
			tc.mutate(&mod)
			if err := sandbox.WriteInstance(layout.InstanceJSONPath(inst.ID), mod); err != nil {
				t.Fatalf("write instance.json: %v", err)
			}

			_, err := mgr.Restore(ctx, mod, RestoreOptions{Name: "compat"})
			if err == nil {
				t.Fatalf("expected incompatibility error for %s", tc.name)
			}
			if got := sandbox.ExitCode(err); got != sandbox.ExitIntegrity {
				t.Fatalf("%s exit code = %d, want %d (%v)", tc.name, got, sandbox.ExitIntegrity, err)
			}
			if stopCalled {
				t.Fatalf("Stop must not be called on incompatible snapshot")
			}
			gotLive, err := os.ReadFile(filepath.Join(dataDir, "app", "orders.ibd"))
			if err != nil || !bytes.Equal(gotLive, liveSentinel) {
				t.Fatalf("live data/ modified on incompatibility")
			}
		})
	}
}

func TestRestore_MissingAndMalformedSnapshotMeta_Exits1(t *testing.T) {
	ctx := context.Background()
	layout, inst, _ := setupTestInstance(t)
	mgr := &Manager{Layout: layout}

	// Missing snapshot -> ExitRuntime (1).
	_, err := mgr.Restore(ctx, inst, RestoreOptions{Name: "does-not-exist"})
	if got := sandbox.ExitCode(err); got != sandbox.ExitRuntime {
		t.Fatalf("missing snapshot exit code = %d, want %d (%v)", got, sandbox.ExitRuntime, err)
	}

	// Malformed JSON -> ExitRuntime (1).
	badDir := layout.SnapshotDir(inst.ID, "corrupt-json")
	if err := os.MkdirAll(filepath.Join(badDir, "data"), 0o700); err != nil {
		t.Fatalf("mkdir bad snap: %v", err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "snapshot.json"), []byte("{not valid json"), 0o600); err != nil {
		t.Fatalf("write corrupt snapshot.json: %v", err)
	}
	_, err = mgr.Restore(ctx, inst, RestoreOptions{Name: "corrupt-json"})
	if got := sandbox.ExitCode(err); got != sandbox.ExitRuntime {
		t.Fatalf("malformed snapshot.json exit code = %d, want %d (%v)", got, sandbox.ExitRuntime, err)
	}
}

func TestForceCopyEnv_Parity(t *testing.T) {
	ctx := context.Background()
	srcDir := filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	populateSampleDataDir(t, srcDir)
	wantTree := readTreeMap(t, srcDir)

	// DBBOX_FORCE_COPY=1 forces parallel-copy backend with FallbackUsed=true.
	t.Run("DBBOX_FORCE_COPY", func(t *testing.T) {
		t.Setenv("DBBOX_FORCE_COPY", "1")
		t.Setenv("PRODMASK_SANDBOX_FORCE_COPY", "")

		if got := BackendName(srcDir); got != BackendParallelCopy {
			t.Fatalf("BackendName with DBBOX_FORCE_COPY=1 = %q, want %q", got, BackendParallelCopy)
		}
		dstDir := filepath.Join(t.TempDir(), "dst-forced")
		stats, err := CloneDir(WithSync(ctx), srcDir, dstDir)
		if err != nil {
			t.Fatalf("CloneDir with DBBOX_FORCE_COPY=1 failed: %v", err)
		}
		if stats.Backend != BackendParallelCopy || !stats.FallbackUsed {
			t.Fatalf("unexpected stats under forced copy: %+v", stats)
		}
		if stats.Files != len(wantTree) {
			t.Fatalf("copied file count = %d, want %d", stats.Files, len(wantTree))
		}
		assertTreesEqual(t, wantTree, readTreeMap(t, dstDir))
	})

	// PRODMASK_SANDBOX_FORCE_COPY=1 also forces parallel-copy backend.
	t.Run("PRODMASK_SANDBOX_FORCE_COPY", func(t *testing.T) {
		t.Setenv("DBBOX_FORCE_COPY", "")
		t.Setenv("PRODMASK_SANDBOX_FORCE_COPY", "1")

		if got := BackendName(srcDir); got != BackendParallelCopy {
			t.Fatalf("BackendName with PRODMASK_SANDBOX_FORCE_COPY=1 = %q, want %q", got, BackendParallelCopy)
		}
		dstDir := filepath.Join(t.TempDir(), "dst-forced-pm")
		stats, err := CloneDir(ctx, srcDir, dstDir)
		if err != nil {
			t.Fatalf("CloneDir with PRODMASK_SANDBOX_FORCE_COPY=1 failed: %v", err)
		}
		if stats.Backend != BackendParallelCopy || !stats.FallbackUsed {
			t.Fatalf("unexpected stats under forced copy: %+v", stats)
		}
		assertTreesEqual(t, wantTree, readTreeMap(t, dstDir))
	})

	// Parity between default CloneDir and explicit ParallelCopyDir.
	t.Run("DefaultVsParallelCopyParity", func(t *testing.T) {
		t.Setenv("DBBOX_FORCE_COPY", "")
		t.Setenv("PRODMASK_SANDBOX_FORCE_COPY", "")

		dstDefault := filepath.Join(t.TempDir(), "dst-default")
		dstParallel := filepath.Join(t.TempDir(), "dst-parallel")

		stDef, err := CloneDir(ctx, srcDir, dstDefault)
		if err != nil {
			t.Fatalf("default CloneDir failed: %v", err)
		}
		stPar, err := ParallelCopyDir(ctx, srcDir, dstParallel, 4)
		if err != nil {
			t.Fatalf("ParallelCopyDir failed: %v", err)
		}
		if stDef.Files != stPar.Files || stDef.Bytes != stPar.Bytes {
			t.Fatalf("stats mismatch: default=%+v vs parallel=%+v", stDef, stPar)
		}
		assertTreesEqual(t, readTreeMap(t, dstDefault), readTreeMap(t, dstParallel))
	})
}

func TestListAndRemoveSnapshots(t *testing.T) {
	ctx := context.Background()
	layout, inst, instDir := setupTestInstance(t)
	mgr := &Manager{Layout: layout}

	// Empty list before any snapshots exist.
	empty, err := List(instDir)
	if err != nil || len(empty) != 0 {
		t.Fatalf("expected empty snapshot list, got %v (err=%v)", empty, err)
	}

	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "snap-a"}); err != nil {
		t.Fatalf("Save snap-a: %v", err)
	}
	time.Sleep(10 * time.Millisecond)
	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "snap-b"}); err != nil {
		t.Fatalf("Save snap-b: %v", err)
	}

	// Plant a leftover .tmp- directory and verify List ignores it.
	if err := os.MkdirAll(filepath.Join(layout.SnapshotsDir(inst.ID), "snap-c.tmp-abcdef"), 0o700); err != nil {
		t.Fatalf("mkdir fake tmp: %v", err)
	}

	listed, err := mgr.List(instDir)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(listed) != 2 || listed[0].Name != "snap-a" || listed[1].Name != "snap-b" {
		t.Fatalf("unexpected List output: %+v", listed)
	}

	// Activate snap-a via Restore, then verify Remove allows deleting an active
	// independent CoW snapshot and atomically clears ActiveSnapshot in instance.json.
	if _, err := mgr.Restore(ctx, inst, RestoreOptions{Name: "snap-a"}); err != nil {
		t.Fatalf("Restore snap-a: %v", err)
	}
	activeInst, err := sandbox.ReadInstance(layout.InstanceJSONPath(inst.ID))
	if err != nil || activeInst.ActiveSnapshot != "snap-a" {
		t.Fatalf("expected ActiveSnapshot=%q before remove, got %q (err=%v)", "snap-a", activeInst.ActiveSnapshot, err)
	}

	// Remove missing snapshot -> ExitRuntime (1).
	if err := mgr.Remove(ctx, inst, "no-such-snap"); sandbox.ExitCode(err) != sandbox.ExitRuntime {
		t.Fatalf("Remove missing snapshot exit code = %d, want %d (%v)", sandbox.ExitCode(err), sandbox.ExitRuntime, err)
	}

	// Remove invalid name -> ExitUsage (2).
	if err := mgr.Remove(ctx, inst, "../escape"); sandbox.ExitCode(err) != sandbox.ExitUsage {
		t.Fatalf("Remove invalid name exit code = %d, want %d (%v)", sandbox.ExitCode(err), sandbox.ExitUsage, err)
	}

	// Remove active snap-a -> succeeds and clears ActiveSnapshot atomically.
	if err := mgr.Remove(ctx, inst, "snap-a"); err != nil {
		t.Fatalf("Remove active snap-a failed: %v", err)
	}
	afterActiveRemove, err := sandbox.ReadInstance(layout.InstanceJSONPath(inst.ID))
	if err != nil {
		t.Fatalf("read instance.json after active remove: %v", err)
	}
	if afterActiveRemove.ActiveSnapshot != "" {
		t.Fatalf("expected ActiveSnapshot cleared after removing active snapshot, got %q", afterActiveRemove.ActiveSnapshot)
	}
	listed, err = List(instDir)
	if err != nil {
		t.Fatalf("List after active remove failed: %v", err)
	}
	if len(listed) != 1 || listed[0].Name != "snap-b" {
		t.Fatalf("expected only snap-b remaining, got %+v", listed)
	}

	// Remove remaining inactive snap-b -> succeeds.
	if err := mgr.Remove(ctx, inst, "snap-b"); err != nil {
		t.Fatalf("Remove snap-b failed: %v", err)
	}
	listed, err = List(instDir)
	if err != nil {
		t.Fatalf("List after remove failed: %v", err)
	}
	if len(listed) != 0 {
		t.Fatalf("expected zero snapshots remaining, got %+v", listed)
	}
}

func TestParallelCopyDir_RejectsSymlinks(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	dstDir := filepath.Join(tmp, "dst")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	target := filepath.Join(tmp, "secret.txt")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(srcDir, "link.txt")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable without Windows Developer Mode / elevation: %v", err)
		}
		t.Fatalf("create symlink: %v", err)
	}

	if _, err := ParallelCopyDir(ctx, srcDir, dstDir, 2); err == nil {
		t.Fatalf("expected ParallelCopyDir to reject symlink inside source tree")
	}
	if _, err := os.Lstat(dstDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected destination directory not to be left behind on symlink rejection, err=%v", err)
	}
}

func TestProbeExclusiveOpen_TransientRelease(t *testing.T) {
	tmp := t.TempDir()
	ibdata := filepath.Join(tmp, "ibdata1")
	if err := os.WriteFile(ibdata, []byte("innodb-data"), 0o600); err != nil {
		t.Fatalf("write ibdata1: %v", err)
	}

	// Missing file returns nil.
	if err := probeExclusiveOpen(context.Background(), filepath.Join(tmp, "missing-ibdata1")); err != nil {
		t.Fatalf("probeExclusiveOpen on missing file returned error: %v", err)
	}

	// Unlocked existing file succeeds immediately.
	if err := probeExclusiveOpen(context.Background(), ibdata); err != nil {
		t.Fatalf("probeExclusiveOpen on unlocked file returned error: %v", err)
	}

	// On Windows, holding a concurrent open handle blocks exclusive open (share=0)
	// until closed, exercising exponential backoff retry.
	if runtime.GOOS == "windows" {
		f, err := os.OpenFile(ibdata, os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open ibdata1 to simulate transient AV handle: %v", err)
		}
		go func() {
			time.Sleep(150 * time.Millisecond)
			_ = f.Close()
		}()
		start := time.Now()
		if err := probeExclusiveOpen(context.Background(), ibdata); err != nil {
			t.Fatalf("probeExclusiveOpen failed after transient handle release: %v", err)
		}
		if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
			t.Fatalf("expected probeExclusiveOpen to retry until handle release, finished in %v", elapsed)
		}
	}
}

func TestBuildAndVerifyManifest_SortedPOSIXPaths(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	populateSampleDataDir(t, dataDir)

	meta, err := BuildManifest(dataDir, sandbox.SnapshotMeta{
		Name:    "sorted",
		Engine:  "mysql",
		Version: "8.4.13",
		LCTN:    1,
	}, false)
	if err != nil {
		t.Fatalf("BuildManifest failed: %v", err)
	}
	for i, f := range meta.Files {
		if strings.Contains(f.RelPath, `\`) {
			t.Fatalf("manifest RelPath contains backslash: %q", f.RelPath)
		}
		if i > 0 && meta.Files[i-1].RelPath >= f.RelPath {
			t.Fatalf("manifest entries not strictly sorted: %q >= %q", meta.Files[i-1].RelPath, f.RelPath)
		}
	}
	if err := VerifyManifest(dataDir, meta, false); err != nil {
		t.Fatalf("VerifyManifest failed on clean directory: %v", err)
	}

	// Tampering with manifest RelPath to include traversal must fail with ExitIntegrity (5).
	badMeta := meta
	badMeta.Files = append([]sandbox.SnapshotFileEntry(nil), meta.Files...)
	badMeta.Files[0].RelPath = "../escape"
	if err := VerifyManifest(dataDir, badMeta, false); sandbox.ExitCode(err) != sandbox.ExitIntegrity {
		t.Fatalf("traversal RelPath exit code = %d, want %d (%v)", sandbox.ExitCode(err), sandbox.ExitIntegrity, err)
	}
}

func TestMidRestoreCrashAfterStep5b_AbsentPriorData_ReconcileUpdatesMetadata(t *testing.T) {
	ctx := context.Background()
	layout, inst, instDir := setupTestInstance(t)
	dataDir := layout.DataDir(inst.ID)
	origTree := readTreeMap(t, dataDir)
	mgr := &Manager{Layout: layout}

	// Save snapshot with ProvenanceProdMaskMasked.
	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "clean"}); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Simulate an instance whose live data/ was absent prior to restore,
	// with modified metadata and crashed runtime state.
	if err := os.RemoveAll(dataDir); err != nil {
		t.Fatalf("remove live dataDir: %v", err)
	}
	inst.ActiveSnapshot = ""
	inst.Provenance = sandbox.ProvenanceModified
	if err := sandbox.WriteInstance(layout.InstanceJSONPath(inst.ID), inst); err != nil {
		t.Fatalf("write instance.json: %v", err)
	}
	if err := sandbox.WriteRuntimeState(layout.RuntimeJSONPath(inst.ID), sandbox.RuntimeState{
		SchemaVersion:    sandbox.StateSchemaVersion,
		State:            sandbox.StateCrashed,
		Host:             "127.0.0.1",
		Port:             23142,
		DataDir:          dataDir,
		LastCrashSummary: "crash before restore",
	}); err != nil {
		t.Fatalf("write crashed runtime.json: %v", err)
	}

	simCrash := errors.New("simulated crash after Step 5b with absent prior data")
	mgr.TestHookAfterStep5b = func() error { return simCrash }

	_, err := mgr.Restore(ctx, inst, RestoreOptions{Name: "clean"})
	if !errors.Is(err, simCrash) {
		t.Fatalf("expected simulated crash error, got: %v", err)
	}

	// Post-5b state: data/ exists, neither prev nor next exists, intent exists,
	// instance.json still has stale ActiveSnapshot/Provenance.
	intent, err := sandbox.ReadRestoreIntent(layout.RestoreIntentPath(inst.ID))
	if err != nil {
		t.Fatalf("expected restore.intent.json to exist: %v", err)
	}
	if _, serr := os.Lstat(filepath.Join(instDir, intent.PrevDir)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected prev dir absent when prior data/ did not exist, err=%v", serr)
	}
	if _, serr := os.Lstat(filepath.Join(instDir, intent.NextDir)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected next dir absent after Step 5b, err=%v", serr)
	}

	// Reconcile under instance.lock MUST finalize ActiveSnapshot, Provenance,
	// and runtime.json BEFORE deleting restore.intent.json.
	lock, err := flock.Acquire(ctx, layout.InstanceLockPath(inst.ID))
	if err != nil {
		t.Fatalf("acquire instance lock: %v", err)
	}
	err = ReconcileRestoreIntent(instDir)
	_ = lock.Release()
	if err != nil {
		t.Fatalf("ReconcileRestoreIntent failed: %v", err)
	}

	assertTreesEqual(t, origTree, readTreeMap(t, dataDir))
	postInst, err := sandbox.ReadInstance(layout.InstanceJSONPath(inst.ID))
	if err != nil {
		t.Fatalf("read instance.json: %v", err)
	}
	if postInst.ActiveSnapshot != "clean" {
		t.Fatalf("ActiveSnapshot = %q, want %q", postInst.ActiveSnapshot, "clean")
	}
	if postInst.Provenance != sandbox.ProvenanceProdMaskMasked {
		t.Fatalf("Provenance = %q, want %q", postInst.Provenance, sandbox.ProvenanceProdMaskMasked)
	}
	postRT, err := sandbox.ReadRuntimeState(layout.RuntimeJSONPath(inst.ID))
	if err != nil {
		t.Fatalf("read runtime.json: %v", err)
	}
	if postRT.State != sandbox.StateStopped || postRT.LastCrashSummary != "" {
		t.Fatalf("expected clean stopped runtime state, got %+v", postRT)
	}
	if _, serr := os.Lstat(layout.RestoreIntentPath(inst.ID)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected restore.intent.json removed, err=%v", serr)
	}
}

func TestResolveIntentDir_Validation(t *testing.T) {
	instDir := t.TempDir()
	otherDir := t.TempDir()

	// Valid relative names.
	gotPrev, err := resolveIntentDir(instDir, "data.prev-abcdef123456", "data.prev-")
	if err != nil || gotPrev != filepath.Join(instDir, "data.prev-abcdef123456") {
		t.Fatalf("valid relative prev failed: got %q, err=%v", gotPrev, err)
	}
	gotNext, err := resolveIntentDir(instDir, "data.next-abcdef123456", "data.next-")
	if err != nil || gotNext != filepath.Join(instDir, "data.next-abcdef123456") {
		t.Fatalf("valid relative next failed: got %q, err=%v", gotNext, err)
	}

	// Valid absolute path (including different case on Windows).
	absValid := filepath.Join(instDir, "data.prev-998877")
	if runtime.GOOS == "windows" {
		absValid = filepath.Join(strings.ToUpper(instDir), "data.prev-998877")
	}
	if _, err := resolveIntentDir(instDir, absValid, "data.prev-"); err != nil {
		t.Fatalf("valid absolute prev failed: %v", err)
	}

	// Regular file at intent target must be rejected.
	fileTarget := filepath.Join(instDir, "data.prev-regularfile")
	if err := os.WriteFile(fileTarget, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatalf("write fileTarget: %v", err)
	}

	badCases := []struct {
		name   string
		field  string
		prefix string
	}{
		{"empty", "", "data.prev-"},
		{"uppercase DATA", "DATA", "data.prev-"},
		{"lowercase data", "data", "data.prev-"},
		{"snapshots dir", "snapshots", "data.prev-"},
		{"logs dir", "logs", "data.next-"},
		{"credentials file", "credentials.json", "data.prev-"},
		{"wrong prefix next for prev", "data.next-abcdef", "data.prev-"},
		{"wrong prefix prev for next", "data.prev-abcdef", "data.next-"},
		{"uppercase prefix", "DATA.prev-abcdef", "data.prev-"},
		{"bare prefix without suffix", "data.prev-", "data.prev-"},
		{"bare next prefix without suffix", "data.next-", "data.next-"},
		{"relative traversal", "../data.prev-abcdef", "data.prev-"},
		{"nested slash", "sub/data.prev-abcdef", "data.prev-"},
		{"escape absolute dir", filepath.Join(otherDir, "data.prev-abcdef"), "data.prev-"},
		{"non-directory file target", "data.prev-regularfile", "data.prev-"},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := resolveIntentDir(instDir, tc.field, tc.prefix); err == nil {
				t.Fatalf("expected resolveIntentDir(%q, %q) to fail, got %q", tc.field, tc.prefix, got)
			}
		})
	}
}

func TestStaleRunningRuntime_DeadPID_SaveRefuses_RestoreRecoversStopped(t *testing.T) {
	ctx := context.Background()
	layout, inst, _ := setupTestInstance(t)
	dataDir := layout.DataDir(inst.ID)
	origTree := readTreeMap(t, dataDir)

	stopCalled := false
	restartCalled := false
	mgr := &Manager{
		Layout: layout,
		Stop: func(ctx context.Context, inst sandbox.Instance, fast bool) error {
			stopCalled = true
			return nil
		},
		Restart: func(ctx context.Context, inst sandbox.Instance, preferredPort int) (sandbox.RuntimeState, error) {
			restartCalled = true
			return sandbox.RuntimeState{}, nil
		},
	}

	// Save a healthy snapshot while stopped.
	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "healthy"}); err != nil {
		t.Fatalf("initial Save failed: %v", err)
	}

	// Case 1: Stale runtime.json claiming StateRunning with non-matching
	// (dead/reused) DBPID + DBCreateTimeNS and stale live fields.
	exp := time.Now().UTC().Add(time.Hour)
	staleRT := sandbox.RuntimeState{
		SchemaVersion:       sandbox.StateSchemaVersion,
		State:               sandbox.StateRunning,
		Host:                "127.0.0.1",
		Port:                23142,
		Socket:              "/tmp/stale.sock",
		DBPID:               os.Getpid(),
		DBCreateTimeNS:      1, // Guaranteed mismatch against current process creation time -> IsAlive == false
		SupervisorPID:       os.Getpid(),
		SupervisorStartNS:   1,
		ControlEndpoint:     "127.0.0.1:29999",
		ControlNetwork:      "tcp",
		DataDir:             dataDir,
		StartedAt:           time.Now().UTC().Add(-time.Minute),
		ExpiresAt:           &exp,
		PortFallbackWarning: "stale warning",
	}
	if err := sandbox.WriteRuntimeState(layout.RuntimeJSONPath(inst.ID), staleRT); err != nil {
		t.Fatalf("write stale runtime.json: %v", err)
	}

	// Save MUST detect dead DBPID via procinfo.IsAlive and refuse with ExitRuntime (1).
	_, err := mgr.Save(ctx, inst, SaveOptions{Name: "should-refuse"})
	if got := sandbox.ExitCode(err); got != sandbox.ExitRuntime {
		t.Fatalf("Save on stale-running dead PID exit code = %d, want %d (%v)", got, sandbox.ExitRuntime, err)
	}
	if stopCalled || restartCalled {
		t.Fatalf("Stop/Restart must not run on dead-PID refusal")
	}

	// Mutate live data and Restore: MUST treat as crashed -> recover cleanly to
	// stopped without calling Stop or Restart, clearing stale runtime fields.
	if err := os.WriteFile(filepath.Join(dataDir, "ibdata1"), []byte("DIRTY"), 0o600); err != nil {
		t.Fatalf("mutate ibdata1: %v", err)
	}
	res, err := mgr.Restore(ctx, inst, RestoreOptions{Name: "healthy"})
	if err != nil {
		t.Fatalf("Restore on stale-running dead PID failed: %v", err)
	}
	if res.WasRunning || res.Restarted || stopCalled || restartCalled {
		t.Fatalf("expected stopped recovery without Stop/Restart, got res=%+v stop=%v restart=%v", res, stopCalled, restartCalled)
	}
	assertTreesEqual(t, origTree, readTreeMap(t, dataDir))

	postRT, err := sandbox.ReadRuntimeState(layout.RuntimeJSONPath(inst.ID))
	if err != nil {
		t.Fatalf("read runtime.json: %v", err)
	}
	if postRT.State != sandbox.StateStopped ||
		postRT.DBPID != 0 ||
		postRT.SupervisorPID != 0 ||
		postRT.Socket != "" ||
		postRT.ControlEndpoint != "" ||
		postRT.ControlNetwork != "" ||
		postRT.ExpiresAt != nil ||
		postRT.PortFallbackWarning != "" ||
		postRT.LastCrashSummary != "" {
		t.Fatalf("stale runtime fields were not cleared on recovery: %+v", postRT)
	}

	// Case 2: Manager.Status hook overrides stale on-disk StateRunning with StateCrashed.
	if err := sandbox.WriteRuntimeState(layout.RuntimeJSONPath(inst.ID), sandbox.RuntimeState{
		SchemaVersion: sandbox.StateSchemaVersion,
		State:         sandbox.StateRunning,
		Port:          23142,
		DataDir:       dataDir,
	}); err != nil {
		t.Fatalf("write running runtime.json: %v", err)
	}
	statusCalled := 0
	mgr.Status = func(ctx context.Context, got sandbox.Instance) (sandbox.RuntimeState, error) {
		statusCalled++
		return sandbox.RuntimeState{
			SchemaVersion:    sandbox.StateSchemaVersion,
			State:            sandbox.StateCrashed,
			Port:             23142,
			DataDir:          dataDir,
			LastCrashSummary: "reported crashed by supervisor status",
		}, nil
	}

	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "status-crashed"}); sandbox.ExitCode(err) != sandbox.ExitRuntime {
		t.Fatalf("Save with Status=crashed exit code = %d, want %d (%v)", sandbox.ExitCode(err), sandbox.ExitRuntime, err)
	}
	res, err = mgr.Restore(ctx, inst, RestoreOptions{Name: "healthy"})
	if err != nil {
		t.Fatalf("Restore with Status=crashed failed: %v", err)
	}
	if statusCalled != 2 || res.WasRunning || res.Restarted || stopCalled || restartCalled {
		t.Fatalf("unexpected Status=crashed restore outcome: statusCalls=%d res=%+v stop=%v restart=%v", statusCalled, res, stopCalled, restartCalled)
	}
}

func TestStopClearsStaleRuntimeFields(t *testing.T) {
	ctx := context.Background()
	layout, inst, _ := setupTestInstance(t)
	dataDir := layout.DataDir(inst.ID)

	exp := time.Now().UTC().Add(time.Hour)
	if err := sandbox.WriteRuntimeState(layout.RuntimeJSONPath(inst.ID), sandbox.RuntimeState{
		SchemaVersion:       sandbox.StateSchemaVersion,
		State:               sandbox.StateRunning,
		Host:                "127.0.0.1",
		Port:                23142,
		Socket:              "/tmp/db.sock",
		DBPID:               99999,
		SupervisorPID:       99998,
		ControlEndpoint:     "/tmp/ctrl.sock",
		ControlNetwork:      "unix",
		DataDir:             dataDir,
		StartedAt:           time.Now().UTC(),
		ExpiresAt:           &exp,
		PortFallbackWarning: "fallback warning",
	}); err != nil {
		t.Fatalf("write runtime.json: %v", err)
	}

	checked := false
	mgr := &Manager{
		Layout: layout,
		Stop: func(ctx context.Context, got sandbox.Instance, fast bool) error {
			return nil
		},
		Restart: func(ctx context.Context, got sandbox.Instance, preferredPort int) (sandbox.RuntimeState, error) {
			rt, err := sandbox.ReadRuntimeState(layout.RuntimeJSONPath(got.ID))
			if err != nil {
				t.Fatalf("read stopped runtime.json inside Restart: %v", err)
			}
			checked = true
			if rt.State != sandbox.StateStopped ||
				rt.Socket != "" ||
				rt.ControlEndpoint != "" ||
				rt.ControlNetwork != "" ||
				rt.ExpiresAt != nil ||
				rt.PortFallbackWarning != "" ||
				rt.DBPID != 0 ||
				rt.SupervisorPID != 0 {
				t.Fatalf("expected clean stopped runtime.json after Stop, got %+v", rt)
			}
			return sandbox.RuntimeState{
				SchemaVersion: sandbox.StateSchemaVersion,
				State:         sandbox.StateRunning,
				Host:          "127.0.0.1",
				Port:          preferredPort,
				DataDir:       dataDir,
			}, nil
		},
	}

	if _, err := mgr.Save(ctx, inst, SaveOptions{Name: "clean-stop"}); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	if !checked {
		t.Fatalf("Restart callback was not invoked")
	}
}

type cancelAfterFirstRead struct {
	data   []byte
	offset int
	cancel context.CancelFunc
	reads  int
}

func (r *cancelAfterFirstRead) Read(p []byte) (int, error) {
	if r.offset >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.offset:])
	r.offset += n
	r.reads++
	if r.reads == 1 && r.cancel != nil {
		r.cancel()
	}
	return n, nil
}

func TestCopyWithContext_CancelsBetweenChunks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	src := &cancelAfterFirstRead{
		data:   bytes.Repeat([]byte("A"), 3*1024*1024),
		cancel: cancel,
	}
	var dst bytes.Buffer
	buf := make([]byte, 1024*1024)

	_, err := copyWithContext(ctx, &dst, src, buf)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled between chunks, got %v", err)
	}
	if src.reads != 1 {
		t.Fatalf("expected copy to stop after 1 chunk, read %d chunks", src.reads)
	}
}

