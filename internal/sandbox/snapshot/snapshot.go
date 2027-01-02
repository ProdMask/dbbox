package snapshot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/internal/waiting"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
)

// HeaderHashBytes is the number of leading bytes hashed into HeaderSHA256 for
// critical InnoDB/Aria metadata files.
const HeaderHashBytes int64 = 64 * 1024

// Names of folders in snapshots/ that are not snapshots start with these. The
// rest is random: the name of the snapshot is only in its snapshot.json.
const (
	stagingNew     = ".tmp-" // being written
	stagingOld     = ".old-" // being replaced, the only copy until the new one has its name
	stagingDeleted = ".del-" // being deleted
)

// Replaced by tests that watch what is flushed to disk, and when.
var (
	cloneDir = CloneDir
	syncDir  = syncDirBestEffort
)

// StatusFunc optionally resolves live runtime state for an instance while the
// caller holds Tier 2 instance.lock. Implementations MUST NOT re-acquire
// instance.lock.
type StatusFunc func(ctx context.Context, inst sandbox.Instance) (sandbox.RuntimeState, error)

// StopFunc stops a running sandbox daemon while the caller already holds
// Tier 2 instance.lock. Implementations MUST NOT re-acquire instance.lock.
type StopFunc func(ctx context.Context, inst sandbox.Instance, fast bool) error

// RestartFunc starts a sandbox daemon after a snapshot save or restore
// completes. It is invoked strictly AFTER releasing Tier 2 instance.lock to
// guarantee zero caller-supervisor self-deadlock.
type RestartFunc func(ctx context.Context, inst sandbox.Instance, preferredPort int) (sandbox.RuntimeState, error)

// ReleasePortFunc optionally releases a port reservation under Tier 1
// global.lock strictly AFTER releasing Tier 2 instance.lock.
type ReleasePortFunc func(ctx context.Context, inst sandbox.Instance, port int) error

// Manager orchestrates quiesced CoW snapshot saves, integrity-verified
// crash-safe restores, intent reconciliation, listing, and deletion.
type Manager struct {
	Layout      sandbox.Layout
	Status      StatusFunc
	Stop        StopFunc
	Restart     RestartFunc
	ReleasePort ReleasePortFunc
	// Warn optionally receives messages about things that went wrong without making
	// a command fail.
	Warn func(msg string)
	// Progress optionally receives a line every few seconds while a command waits.
	Progress io.Writer

	// Fault-injection hooks for crash-recovery testing between Step 5a/5b/5e.
	TestHookAfterStep5a func() error
	TestHookAfterStep5b func() error
}

// SaveOptions configures Manager.Save.
type SaveOptions struct {
	Name         string
	Note         string
	FastShutdown bool
	VerifyFull   bool
	Force        bool
}

// SaveResult reports metadata and lifecycle outcome of Manager.Save.
type SaveResult struct {
	Meta         sandbox.SnapshotMeta  `json:"meta"`
	CloneStats   CloneStats            `json:"clone_stats"`
	WasRunning   bool                  `json:"was_running"`
	Restarted    bool                  `json:"restarted"`
	RuntimeState *sandbox.RuntimeState `json:"runtime_state,omitempty"`
}

// RestoreOptions configures Manager.Restore.
type RestoreOptions struct {
	Name       string
	VerifyFull bool
}

// RestoreResult reports metadata and lifecycle outcome of Manager.Restore.
type RestoreResult struct {
	Meta         sandbox.SnapshotMeta  `json:"meta"`
	CloneStats   CloneStats            `json:"clone_stats"`
	WasRunning   bool                  `json:"was_running"`
	Restarted    bool                  `json:"restarted"`
	RuntimeState *sandbox.RuntimeState `json:"runtime_state,omitempty"`
}

// isCriticalMetadataFile reports whether relPath (POSIX forward slashes) is an
// InnoDB or Aria critical metadata file whose leading 64 KiB header is always
// hashed into HeaderSHA256.
func isCriticalMetadataFile(relPath string) bool {
	lower := strings.ToLower(relPath)
	switch lower {
	case "ibdata1",
		"mysql.ibd",
		"aria_log_control",
		"ib_logfile0",
		"ib_logfile1",
		"#ib_16384_0.dblwr",
		"#ib_16384_1.dblwr":
		return true
	}
	return strings.HasPrefix(lower, "#innodb_redo/")
}

// BuildManifest walks dataDir in deterministic sorted POSIX relative-path
// order, recording RelPath and Size for every regular file, computing
// HeaderSHA256 (first 64 KiB) for critical InnoDB/Aria metadata files, and
// optionally computing FullSHA256 for every file when verifyFull is true.
func BuildManifest(dataDir string, metaBase sandbox.SnapshotMeta, verifyFull bool) (sandbox.SnapshotMeta, error) {
	rootInfo, err := os.Lstat(dataDir)
	if err != nil {
		return sandbox.SnapshotMeta{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("stat data directory %q", dataDir), err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return sandbox.SnapshotMeta{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("data path %q is not a regular directory", dataDir), nil)
	}

	type rawFile struct {
		rel  string
		full string
		size int64
	}
	var rawFiles []rawFile

	walkErr := filepath.WalkDir(dataDir, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if path == dataDir {
			return nil
		}
		rel, err := filepath.Rel(dataDir, path)
		if err != nil {
			return err
		}
		posixRel := filepath.ToSlash(rel)
		typ := d.Type()
		if typ&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink %q in snapshot data", posixRel)
		}
		if typ&os.ModeIrregular != 0 {
			return fmt.Errorf("refusing irregular entry %q in snapshot data", posixRel)
		}
		if d.IsDir() {
			return nil
		}
		if !typ.IsRegular() {
			return fmt.Errorf("refusing non-regular file %q in snapshot data", posixRel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing non-regular file %q in snapshot data", posixRel)
		}
		rawFiles = append(rawFiles, rawFile{
			rel:  posixRel,
			full: path,
			size: info.Size(),
		})
		return nil
	})
	if walkErr != nil {
		return sandbox.SnapshotMeta{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("walk data directory %q", dataDir), walkErr)
	}

	sort.Slice(rawFiles, func(i, j int) bool {
		return rawFiles[i].rel < rawFiles[j].rel
	})

	entries := make([]sandbox.SnapshotFileEntry, 0, len(rawFiles))
	var totalBytes int64
	for _, rf := range rawFiles {
		needHeader := isCriticalMetadataFile(rf.rel)
		entry := sandbox.SnapshotFileEntry{
			RelPath: rf.rel,
			Size:    rf.size,
		}
		if needHeader || verifyFull {
			hdrHex, fullHex, hashErr := hashFileDigests(rf.full, needHeader, verifyFull)
			if hashErr != nil {
				return sandbox.SnapshotMeta{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("hash snapshot file %q", rf.rel), hashErr)
			}
			entry.HeaderSHA256 = hdrHex
			entry.FullSHA256 = fullHex
		}
		entries = append(entries, entry)
		totalBytes += rf.size
	}

	meta := metaBase
	if meta.SchemaVersion == 0 {
		meta.SchemaVersion = sandbox.StateSchemaVersion
	}
	meta.FullHashed = verifyFull
	meta.FileCount = len(entries)
	meta.TotalBytes = totalBytes
	meta.Files = entries
	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = time.Now().UTC()
	}
	return meta, nil
}

// VerifyManifest validates snapDataDir against meta: exact file inventory (no
// missing or extra files), exact byte sizes, all HeaderSHA256 digests, and
// FullSHA256 digests whenever requireFull is true or FullSHA256 is present.
// Any integrity discrepancy returns *sandbox.ExitError with ExitIntegrity (5).
func VerifyManifest(snapDataDir string, meta sandbox.SnapshotMeta, requireFull bool) error {
	if requireFull && !meta.FullHashed {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitIntegrity,
			fmt.Sprintf("snapshot %q has no checksums of whole files, and --verify needs them", meta.Name),
			"only snapshots that were saved with --full-checksums have them",
			nil,
		)
	}
	if meta.FileCount != len(meta.Files) {
		return sandbox.NewExitError(
			sandbox.ExitIntegrity,
			fmt.Sprintf("snapshot %q manifest file_count (%d) does not match files length (%d)", meta.Name, meta.FileCount, len(meta.Files)),
			nil,
		)
	}

	expected := make(map[string]sandbox.SnapshotFileEntry, len(meta.Files))
	var expectedTotal int64
	for _, entry := range meta.Files {
		if err := validateManifestRelPath(entry.RelPath); err != nil {
			return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("snapshot %q contains invalid manifest path %q", meta.Name, entry.RelPath), err)
		}
		if entry.Size < 0 {
			return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("snapshot %q contains negative file size for %q", meta.Name, entry.RelPath), nil)
		}
		if _, dup := expected[entry.RelPath]; dup {
			return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("snapshot %q manifest contains duplicate path %q", meta.Name, entry.RelPath), nil)
		}
		if requireFull && entry.FullSHA256 == "" {
			return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("snapshot %q missing full SHA-256 digest for %q", meta.Name, entry.RelPath), nil)
		}
		if isCriticalMetadataFile(entry.RelPath) && entry.HeaderSHA256 == "" {
			return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("snapshot %q missing header SHA-256 digest for critical file %q", meta.Name, entry.RelPath), nil)
		}
		expected[entry.RelPath] = entry
		expectedTotal += entry.Size
	}
	if expectedTotal != meta.TotalBytes {
		return sandbox.NewExitError(
			sandbox.ExitIntegrity,
			fmt.Sprintf("snapshot %q manifest total_bytes (%d) does not match sum of file sizes (%d)", meta.Name, meta.TotalBytes, expectedTotal),
			nil,
		)
	}

	rootInfo, err := os.Lstat(snapDataDir)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("snapshot %q data directory %q is missing or unreadable", meta.Name, snapDataDir), err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("snapshot %q data path %q is not a regular directory", meta.Name, snapDataDir), nil)
	}

	seen := make(map[string]struct{}, len(expected))
	var actualTotal int64

	walkErr := filepath.WalkDir(snapDataDir, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("walk snapshot data %q", snapDataDir), werr)
		}
		if path == snapDataDir {
			return nil
		}
		rel, err := filepath.Rel(snapDataDir, path)
		if err != nil {
			return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("relative path for %q", path), err)
		}
		posixRel := filepath.ToSlash(rel)

		typ := d.Type()
		if typ&os.ModeSymlink != 0 {
			return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("snapshot %q contains unexpected symlink %q", meta.Name, posixRel), nil)
		}
		if typ&os.ModeIrregular != 0 {
			return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("snapshot %q contains unexpected irregular entry %q", meta.Name, posixRel), nil)
		}
		if d.IsDir() {
			return nil
		}
		if !typ.IsRegular() {
			return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("snapshot %q contains unexpected non-regular file %q", meta.Name, posixRel), nil)
		}

		entry, ok := expected[posixRel]
		if !ok {
			return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("snapshot %q contains unexpected extra file %q", meta.Name, posixRel), nil)
		}

		info, err := d.Info()
		if err != nil {
			return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("stat snapshot file %q", posixRel), err)
		}
		if !info.Mode().IsRegular() {
			return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("snapshot %q file %q is not a regular file", meta.Name, posixRel), nil)
		}
		if info.Size() != entry.Size {
			return sandbox.NewExitError(
				sandbox.ExitIntegrity,
				fmt.Sprintf("snapshot %q file %q size mismatch: got %d bytes, want %d bytes", meta.Name, posixRel, info.Size(), entry.Size),
				nil,
			)
		}

		needHeader := entry.HeaderSHA256 != ""
		needFull := requireFull || entry.FullSHA256 != ""
		if needHeader || needFull {
			gotHeader, gotFull, hashErr := hashFileDigests(path, needHeader, needFull)
			if hashErr != nil {
				return sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("read snapshot file %q for verification", posixRel), hashErr)
			}
			if needHeader && !strings.EqualFold(gotHeader, entry.HeaderSHA256) {
				return sandbox.NewExitError(
					sandbox.ExitIntegrity,
					fmt.Sprintf("snapshot %q header SHA-256 mismatch for %q: got %s, want %s", meta.Name, posixRel, gotHeader, entry.HeaderSHA256),
					nil,
				)
			}
			if needFull && !strings.EqualFold(gotFull, entry.FullSHA256) {
				return sandbox.NewExitError(
					sandbox.ExitIntegrity,
					fmt.Sprintf("snapshot %q full SHA-256 mismatch for %q: got %s, want %s", meta.Name, posixRel, gotFull, entry.FullSHA256),
					nil,
				)
			}
		}

		seen[posixRel] = struct{}{}
		actualTotal += info.Size()
		return nil
	})
	if walkErr != nil {
		return walkErr
	}

	if len(seen) != len(expected) {
		var missing []string
		for rel := range expected {
			if _, ok := seen[rel]; !ok {
				missing = append(missing, rel)
			}
		}
		sort.Strings(missing)
		return sandbox.NewExitError(
			sandbox.ExitIntegrity,
			fmt.Sprintf("snapshot %q is missing %d file(s), starting with %q", meta.Name, len(missing), missing[0]),
			nil,
		)
	}
	if actualTotal != meta.TotalBytes {
		return sandbox.NewExitError(
			sandbox.ExitIntegrity,
			fmt.Sprintf("snapshot %q total byte count mismatch: got %d, want %d", meta.Name, actualTotal, meta.TotalBytes),
			nil,
		)
	}
	return nil
}

func validateManifestRelPath(rel string) error {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") {
		return errors.New("path must be a non-empty POSIX relative path")
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid path segment %q", seg)
		}
	}
	return nil
}

func hashFileDigests(path string, needHeader, needFull bool) (headerHex, fullHex string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = f.Close() }()

	if !needFull {
		hdr := sha256.New()
		if _, err := io.Copy(hdr, io.LimitReader(f, HeaderHashBytes)); err != nil {
			return "", "", err
		}
		return hex.EncodeToString(hdr.Sum(nil)), "", nil
	}

	full := sha256.New()
	var hdr io.Writer
	var hdrHash interface{ Sum([]byte) []byte }
	if needHeader {
		h := sha256.New()
		hdr = h
		hdrHash = h
	}

	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	buf := *bufPtr

	var hdrRemaining = HeaderHashBytes
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			_, _ = full.Write(chunk)
			if hdr != nil && hdrRemaining > 0 {
				take := int64(n)
				if take > hdrRemaining {
					take = hdrRemaining
				}
				_, _ = hdr.Write(chunk[:take])
				hdrRemaining -= take
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return "", "", rerr
		}
	}

	if hdrHash != nil {
		headerHex = hex.EncodeToString(hdrHash.Sum(nil))
	}
	fullHex = hex.EncodeToString(full.Sum(nil))
	return headerHex, fullHex, nil
}

// Save creates a quiesced, integrity-manifested CoW snapshot of inst.
// If the instance is running, Save stops it under Tier 2 instance.lock, probes
// exclusive access to ibdata1, clones data/ into a staging directory, commits
// atomically, releases instance.lock, and ONLY THEN restarts the instance on
// its prior port. It is restarted after a failure, too.
func (m *Manager) Save(ctx context.Context, inst sandbox.Instance, opts SaveOptions) (SaveResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandbox.ValidateSnapshotName(opts.Name); err != nil {
		return SaveResult{}, err
	}
	if strings.TrimSpace(inst.ID) == "" {
		return SaveResult{}, sandbox.NewExitError(sandbox.ExitUsage, "sandbox ID must not be empty", nil)
	}

	lock, err := m.acquireLock(ctx, inst)
	if err != nil {
		return SaveResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "acquire sandbox lock for snapshot save", err)
	}
	defer func() { _ = lock.Release() }()

	var pause serverPause
	res, err := m.save(ctx, inst, opts, &pause)
	_ = lock.Release()
	res.WasRunning = pause.wasRunning
	res.RuntimeState, err = m.resume(ctx, pause, fmt.Sprintf("snapshot %q was not saved", opts.Name), err)
	res.Restarted = res.RuntimeState != nil
	return res, err
}

// save is the part of Save that needs the instance lock.
func (m *Manager) save(ctx context.Context, inst sandbox.Instance, opts SaveOptions, pause *serverPause) (SaveResult, error) {
	instDir := m.Layout.InstanceDir(inst.ID)
	if err := ReconcileRestoreIntent(instDir); err != nil {
		return SaveResult{}, err
	}
	if err := RecoverReplaced(instDir); err != nil {
		return SaveResult{}, err
	}

	// Refresh instance metadata from disk so Provenance/Engine/LCTN are authoritative.
	// Without it the instance was removed meanwhile: don't bring its folder back.
	onDisk, err := sandbox.ReadInstance(m.Layout.InstanceJSONPath(inst.ID))
	if errors.Is(err, os.ErrNotExist) {
		return SaveResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("sandbox %q does not exist any more", inst.Name), err).Because(sandbox.ReasonNotFound)
	}
	if err != nil {
		return SaveResult{}, err
	}
	inst = onDisk
	if inst.LoadState == sandbox.LoadStateLoading {
		return SaveResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("cannot save snapshot %q: the dump of sandbox %q is not completely loaded", opts.Name, inst.Name), nil).Because(sandbox.ReasonNotLoaded)
	}

	rt, rtExists, err := m.resolveRuntimeState(ctx, inst)
	if err != nil {
		return SaveResult{}, err
	}
	if rtExists && rt.State == sandbox.StateCrashed {
		return SaveResult{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("cannot save snapshot %q: sandbox %q is in crashed state", opts.Name, inst.Name),
			"recover the sandbox with 'up' or restore an earlier snapshot before saving a new snapshot",
			nil,
		)
	}

	snapsDir := m.Layout.SnapshotsDir(inst.ID)
	snapDir := m.Layout.SnapshotDir(inst.ID, opts.Name)
	overwriting := false
	if _, serr := os.Lstat(snapDir); serr == nil {
		if !opts.Force {
			return SaveResult{}, sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				fmt.Sprintf("snapshot %q already exists for sandbox %q", opts.Name, inst.Name),
				"choose a different snapshot name or pass --force to overwrite atomically",
				nil,
			).Because(sandbox.ReasonExists)
		}
		overwriting = true
	} else if !errors.Is(serr, os.ErrNotExist) {
		return SaveResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("inspect snapshot path %q", snapDir), serr)
	}

	if err := m.stopServer(ctx, inst, rt, rtExists, opts.FastShutdown, pause); err != nil {
		return SaveResult{}, err
	}

	dataDir := m.Layout.DataDir(inst.ID)
	if err := procinfo.ProbeDataDir(dataDir); err != nil {
		return SaveResult{}, err
	}

	if err := os.MkdirAll(snapsDir, 0o700); err != nil {
		return SaveResult{}, sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("create snapshots directory %q", snapsDir), err)
	}
	syncDir(instDir)

	suffix, err := randomHex(6)
	if err != nil {
		return SaveResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "generate snapshot staging suffix", err)
	}
	stageDir := filepath.Join(snapsDir, stagingNew+suffix)
	stageDataDir := filepath.Join(stageDir, "data")
	if err := os.Mkdir(stageDir, 0o700); err != nil {
		return SaveResult{}, sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("create snapshot staging directory %q", stageDir), err)
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = sandbox.RemoveAllWithRetry(stageDir)
		}
	}()

	cloneStats, err := m.copyData(ctx, inst, dataDir, stageDataDir)
	if err != nil {
		return SaveResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("clone datadir for snapshot %q", opts.Name), err)
	}

	metaBase := sandbox.SnapshotMeta{
		SchemaVersion: sandbox.StateSchemaVersion,
		Name:          opts.Name,
		Note:          opts.Note,
		Engine:        inst.Engine,
		Version:       inst.Version,
		LCTN:          inst.LCTN,
		Database:      inst.Database,
		Provenance:    inst.Provenance,
		CoWBackend:    cloneStats.Backend,
		FastQuiesce:   opts.FastShutdown,
		CreatedAt:     time.Now().UTC(),
	}
	meta, err := BuildManifest(stageDataDir, metaBase, opts.VerifyFull)
	if err != nil {
		return SaveResult{}, err
	}
	if err := sandbox.WriteSnapshotMeta(filepath.Join(stageDir, "snapshot.json"), meta); err != nil {
		return SaveResult{}, err
	}
	syncDir(stageDir)
	syncDir(snapsDir)

	oldDir := filepath.Join(snapsDir, stagingOld+suffix)
	if overwriting {
		if err := sandbox.RenameWithRetry(snapDir, oldDir); err != nil {
			return SaveResult{}, sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("stage existing snapshot %q for overwrite", opts.Name), err)
		}
	}
	if err := sandbox.RenameWithRetry(stageDir, snapDir); err != nil {
		if overwriting {
			if rerr := sandbox.RenameWithRetry(oldDir, snapDir); rerr != nil {
				err = fmt.Errorf("%w; the old snapshot is in %q until the next snapshot command puts it back: %w", err, oldDir, rerr)
			}
		}
		return SaveResult{}, sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("commit snapshot %q", opts.Name), err)
	}
	cleanupStage = false
	syncDir(snapsDir)
	if overwriting {
		m.warnUndeleted(deleteSnapshotDir(snapsDir, oldDir))
	}

	return SaveResult{Meta: meta, CloneStats: cloneStats}, nil
}

// Restore replaces an instance's live data/ from a verified snapshot using the
// crash-safe restore.intent.json journal protocol. Compatibility and manifest
// verification run strictly BEFORE stopping the daemon or touching live data/.
func (m *Manager) Restore(ctx context.Context, inst sandbox.Instance, opts RestoreOptions) (RestoreResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandbox.ValidateSnapshotName(opts.Name); err != nil {
		return RestoreResult{}, err
	}
	if strings.TrimSpace(inst.ID) == "" {
		return RestoreResult{}, sandbox.NewExitError(sandbox.ExitUsage, "sandbox ID must not be empty", nil)
	}

	lock, err := m.acquireLock(ctx, inst)
	if err != nil {
		return RestoreResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "acquire sandbox lock for snapshot restore", err)
	}
	defer func() { _ = lock.Release() }()

	var pause serverPause
	res, err := m.restore(ctx, inst, opts, &pause)
	_ = lock.Release()
	res.WasRunning = pause.wasRunning
	failure := fmt.Sprintf("snapshot %q was not restored", opts.Name)
	if pause.restored {
		failure = fmt.Sprintf("snapshot %q was restored, but a last step failed", opts.Name)
	}
	res.RuntimeState, err = m.resume(ctx, pause, failure, err)
	if err != nil && pause.restored && !pause.stopped {
		err = sandbox.WrapExitError(failure, err)
	}
	res.Restarted = res.RuntimeState != nil
	return res, err
}

// restore is the part of Restore that needs the instance lock.
func (m *Manager) restore(ctx context.Context, inst sandbox.Instance, opts RestoreOptions, pause *serverPause) (RestoreResult, error) {
	instDir := m.Layout.InstanceDir(inst.ID)
	if err := ReconcileRestoreIntent(instDir); err != nil {
		return RestoreResult{}, err
	}
	if err := RecoverReplaced(instDir); err != nil {
		return RestoreResult{}, err
	}

	// Refresh instance metadata from disk if present.
	instPath := m.Layout.InstanceJSONPath(inst.ID)
	instOnDisk := false
	if onDisk, rerr := sandbox.ReadInstance(instPath); rerr == nil {
		inst = onDisk
		instOnDisk = true
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return RestoreResult{}, rerr
	}

	// Step 2: Read snapshot.json; missing or malformed JSON -> ExitRuntime (1).
	meta, err := sandbox.ReadSnapshotMeta(m.Layout.SnapshotMetaPath(inst.ID, opts.Name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return RestoreResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("snapshot %q does not exist for sandbox %q", opts.Name, inst.Name), err).Because(sandbox.ReasonNotFound)
		}
		return RestoreResult{}, err
	}

	// Verify (engine, version, lctn) compatibility BEFORE touching live data/.
	if meta.Engine != inst.Engine || !canUseData(inst.Version, meta.Version) || meta.LCTN != inst.LCTN {
		return RestoreResult{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitIntegrity,
			fmt.Sprintf(
				"snapshot %q is incompatible with sandbox %q (snapshot: %s@%s lctn=%d, sandbox: %s@%s lctn=%d)",
				opts.Name, inst.Name,
				meta.Engine, meta.Version, meta.LCTN,
				inst.Engine, inst.Version, inst.LCTN,
			),
			"a snapshot can be restored with the same or a later patch version of its series (8.4.x), and the same engine and lower_case_table_names",
			nil,
		)
	}

	// Verify snapshot manifest integrity BEFORE stopping daemon or touching live data/.
	snapDataDir := filepath.Join(m.Layout.SnapshotDir(inst.ID, opts.Name), "data")
	if err := VerifyManifest(snapDataDir, meta, opts.VerifyFull); err != nil {
		return RestoreResult{}, err
	}

	rt, rtExists, err := m.resolveRuntimeState(ctx, inst)
	if err != nil {
		return RestoreResult{}, err
	}
	wasCrashed := rtExists && rt.State == sandbox.StateCrashed
	if err := m.stopServer(ctx, inst, rt, rtExists, true, pause); err != nil {
		return RestoreResult{}, err
	}

	dataDir := m.Layout.DataDir(inst.ID)
	if err := procinfo.ProbeDataDir(dataDir); err != nil {
		return RestoreResult{}, err
	}

	// Step 3: Clone snapshot data into <inst>/data.next-<rand>.
	suffix, err := randomHex(6)
	if err != nil {
		return RestoreResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "generate restore staging suffix", err)
	}
	prevName := "data.prev-" + suffix
	nextName := "data.next-" + suffix
	prevDir := filepath.Join(instDir, prevName)
	nextDir := filepath.Join(instDir, nextName)

	cloneStats, err := m.copyData(ctx, inst, snapDataDir, nextDir)
	if err != nil {
		_ = sandbox.RemoveAllWithRetry(nextDir)
		return RestoreResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("clone snapshot %q for restore", opts.Name), err)
	}
	syncDir(instDir)

	snapName := meta.Name
	if snapName == "" {
		snapName = opts.Name
	}

	// Step 4: Persist and fsync restore.intent.json BEFORE Step 5a.
	intentPath := m.Layout.RestoreIntentPath(inst.ID)
	intent := sandbox.RestoreIntent{
		SchemaVersion: sandbox.StateSchemaVersion,
		SnapshotName:  snapName,
		PrevDir:       prevName,
		NextDir:       nextName,
		Provenance:    meta.Provenance,
		CreatedAt:     time.Now().UTC(),
	}
	if err := sandbox.WriteRestoreIntent(intentPath, intent); err != nil {
		_ = sandbox.RemoveAllWithRetry(nextDir)
		return RestoreResult{}, err
	}

	// Step 5a: rename(data, prev).
	dataExists, err := pathExists(dataDir)
	if err != nil {
		return RestoreResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("stat live datadir %q", dataDir), err)
	}
	if dataExists {
		if err := sandbox.RenameWithRetry(dataDir, prevDir); err != nil {
			_ = dropRestore(intentPath, nextDir)
			return RestoreResult{}, sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("move live data to %q", prevName), err)
		}
	}

	if m.TestHookAfterStep5a != nil {
		if err := m.TestHookAfterStep5a(); err != nil {
			return RestoreResult{}, err
		}
	}

	// Step 5b: rename(next, data).
	if err := sandbox.RenameWithRetry(nextDir, dataDir); err != nil {
		// Roll back live data immediately if Step 5b failed with an OS error.
		// Only delete restore.intent.json and nextDir if no rollback was needed
		// or the rollback succeeded; if rollback failed, preserve intent on disk
		// so ReconcileRestoreIntent recovers prev -> data on the next command.
		var rbErr error
		if dataExists {
			rbErr = sandbox.RenameWithRetry(prevDir, dataDir)
		}
		if !dataExists || rbErr == nil {
			_ = dropRestore(intentPath, nextDir)
		}
		return RestoreResult{}, sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("activate restored data from %q", nextName), err)
	}

	// The next command completes the restore, whatever fails from here on.
	pause.restored = true

	if m.TestHookAfterStep5b != nil {
		if err := m.TestHookAfterStep5b(); err != nil {
			return RestoreResult{}, err
		}
	}

	syncDir(instDir)

	// Step 5c: Atomically update instance.json (and clear crashed runtime state).
	inst.ActiveSnapshot = snapName
	inst.Provenance = meta.Provenance
	inst.UpdatedAt = time.Now().UTC()
	if instOnDisk {
		if err := sandbox.WriteInstance(instPath, inst); err != nil {
			return RestoreResult{}, err
		}
	}
	if wasCrashed {
		cleanStopped := stoppedRuntimeState(rt, dataDir, time.Now().UTC())
		if err := sandbox.WriteRuntimeState(m.Layout.RuntimeJSONPath(inst.ID), cleanStopped); err != nil {
			return RestoreResult{}, err
		}
	}

	// Step 5d: Remove restore.intent.json before removing prev.
	if err := sandbox.RemoveWithRetry(intentPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return RestoreResult{}, sandbox.NewExitError(sandbox.ExitStateIO, "remove restore intent journal", err)
	}

	syncDir(instDir)

	// Step 5e: Remove prev backup directory. The restore is done, whatever happens.
	if dataExists {
		m.warnUndeleted(sandbox.RemoveAllWithRetry(prevDir))
	}

	return RestoreResult{Meta: meta, CloneStats: cloneStats}, nil
}

// serverPause is what a snapshot command has to know about the server that it
// stops for a while.
type serverPause struct {
	inst       sandbox.Instance
	port       int
	wasRunning bool
	stopped    bool   // it has ended because of this command
	state      string // in which state it is after a failed stop
	restored   bool   // data/ is that of the snapshot
}

// stopServer stops a running server and notes in pause what resume has to do.
func (m *Manager) stopServer(ctx context.Context, inst sandbox.Instance, rt sandbox.RuntimeState, rtExists, fast bool, pause *serverPause) error {
	pause.inst = inst
	pause.port = rt.Port
	if pause.port == 0 {
		pause.port = inst.LastPort
	}
	if !rtExists || rt.State != sandbox.StateRunning {
		return nil
	}
	if m.Stop == nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "cannot stop the running sandbox: Stop callback is not configured", nil)
	}
	// One that somebody else has told to stop is not started again.
	pause.wasRunning = rt.StopRequestedAt == nil

	// A stop works on a full disk, a start doesn't.
	if err := sandbox.WriteRuntimeState(m.Layout.RuntimeJSONPath(inst.ID), rt); err != nil {
		pause.state = "still runs"
		return err
	}

	// Ctrl+C does not end the wait: this command has to start the server again.
	unhook := context.AfterFunc(ctx, func() {
		if m.Progress != nil && pause.wasRunning {
			fmt.Fprintf(m.Progress, "interrupted: sandbox %q is started again as soon as its server has stopped\n", inst.Name)
		}
	})
	defer unhook()
	ctx = context.WithoutCancel(ctx)

	if err := m.Stop(ctx, inst, fast); err != nil {
		now, exists, rerr := m.resolveRuntimeState(ctx, inst)
		switch {
		case errors.Is(err, sandbox.ErrStillStopping):
			pause.state = "is still shutting down"
		case rerr == nil && exists && now.State == sandbox.StateRunning:
			pause.state = "still runs"
		default:
			pause.stopped = pause.wasRunning
		}
		return err
	}
	pause.stopped = pause.wasRunning
	return sandbox.WriteRuntimeState(m.Layout.RuntimeJSONPath(inst.ID), stoppedRuntimeState(rt, m.Layout.DataDir(inst.ID), time.Now().UTC()))
}

// resume starts the server again if this command has stopped it, whether the
// command has worked (err is nil) or not. After a failure the error says in which
// state the sandbox is. The caller has released the instance lock.
func (m *Manager) resume(ctx context.Context, pause serverPause, failure string, err error) (*sandbox.RuntimeState, error) {
	if !pause.stopped {
		if err == nil && !pause.wasRunning && m.ReleasePort != nil && pause.port > 0 {
			_ = m.ReleasePort(ctx, pause.inst, pause.port)
		}
		if err != nil && pause.state != "" {
			err = sandbox.WrapExitError(fmt.Sprintf("%s, sandbox %q %s", failure, pause.inst.Name, pause.state), err)
		}
		return nil, err
	}

	if m.Restart == nil {
		return nil, errors.Join(err, sandbox.NewExitError(sandbox.ExitRuntime, "cannot start the sandbox again: Restart callback is not configured", nil))
	}
	rt, rerr := m.Restart(context.WithoutCancel(ctx), pause.inst, pause.port)
	switch {
	case err == nil && rerr == nil:
		return &rt, nil
	case err == nil:
		return nil, sandbox.WrapExitError(fmt.Sprintf("the snapshot command has worked, but sandbox %q is stopped because it could not be started again", pause.inst.Name), rerr)
	case rerr == nil:
		return &rt, sandbox.WrapExitError(fmt.Sprintf("%s, sandbox %q was started again", failure, pause.inst.Name), err)
	default:
		return nil, sandbox.WrapExitError(fmt.Sprintf("%s, sandbox %q is stopped because it could not be started again (%v)", failure, pause.inst.Name, rerr), err)
	}
}

func (m *Manager) acquireLock(ctx context.Context, inst sandbox.Instance) (*flock.FileLock, error) {
	defer waiting.Note(m.Progress, fmt.Sprintf("waiting for another command that works on sandbox %q", inst.Name))()
	lock, err := flock.Acquire(ctx, m.Layout.InstanceLockPath(inst.ID))
	if err != nil {
		return nil, err
	}
	_ = lock.WriteHolderInfo(os.Getpid())
	return lock, nil
}

// copyData copies a data folder and flushes the copy to disk: the caller renames
// it and deletes older data afterwards.
func (m *Manager) copyData(ctx context.Context, inst sandbox.Instance, src, dst string) (CloneStats, error) {
	defer waiting.Note(m.Progress, fmt.Sprintf("copying the data of sandbox %q", inst.Name))()
	return cloneDir(WithSync(ctx), src, dst)
}

// warnUndeleted reports a folder that is not needed any more but could not be
// deleted.
func (m *Manager) warnUndeleted(err error) {
	if err != nil && m.Warn != nil {
		m.Warn(fmt.Sprintf("some old files could not be deleted, 'prune' removes them later: %v", err))
	}
}

// deleteSnapshotDir deletes a folder in snapshots/ that nobody needs any more. It
// gets another name first, so that an interruption doesn't bring it back.
func deleteSnapshotDir(snapsDir, dir string) error {
	suffix, err := randomHex(6)
	if err != nil {
		return err
	}
	deleted := filepath.Join(snapsDir, stagingDeleted+suffix)
	if err := sandbox.RenameWithRetry(dir, deleted); err != nil {
		return err
	}
	return sandbox.RemoveAllWithRetry(deleted)
}

// replacedSnapshots returns the folders of snapshots that an interrupted
// overwrite has left without their name, by that name, the newest first. moved
// tells that one of them has disappeared since entries were read.
func replacedSnapshots(snapsDir string, entries []os.DirEntry) (found map[string][]replaced, moved bool) {
	found = map[string][]replaced{}
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), stagingOld) {
			continue
		}
		dir := filepath.Join(snapsDir, entry.Name())
		meta, err := sandbox.ReadSnapshotMeta(filepath.Join(dir, "snapshot.json"))
		if err != nil || sandbox.ValidateSnapshotName(meta.Name) != nil {
			// Without its name it can't be used. prune lists it.
			if there, serr := pathExists(dir); serr == nil && !there {
				moved = true
			}
			continue
		}
		found[meta.Name] = append(found[meta.Name], replaced{dir: dir, meta: meta})
	}
	for _, list := range found {
		sort.Slice(list, func(i, j int) bool { return list[i].meta.CreatedAt.After(list[j].meta.CreatedAt) })
	}
	return found, moved
}

type replaced struct {
	dir  string
	meta sandbox.SnapshotMeta
}

// RecoverReplaced gives a snapshot its name back when "snap save --force" was
// interrupted after it had taken it away, and deletes replaced snapshots that are
// not needed any more. Callers MUST hold Tier 2 instance.lock for instDir.
func RecoverReplaced(instDir string) error {
	snapsDir := filepath.Join(instDir, "snapshots")
	entries, err := readSnapshotsDir(snapsDir)
	if err != nil {
		return err
	}
	found, _ := replacedSnapshots(snapsDir, entries)
	for name, list := range found {
		snapDir := filepath.Join(snapsDir, name)
		there, err := pathExists(snapDir)
		if err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("inspect snapshot path %q", snapDir), err)
		}
		if !there {
			if err := sandbox.RenameWithRetry(list[0].dir, snapDir); err != nil {
				return sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("put back snapshot %q, which was being replaced", name), err)
			}
			syncDir(snapsDir)
			list = list[1:]
		}
		for _, old := range list {
			_ = deleteSnapshotDir(snapsDir, old.dir)
		}
	}
	return nil
}

// dropRestore deletes the journal of a restore that is not carried out, and then
// its copy. The other way round, an interruption would leave what a finished
// restore leaves. Without the journal prune deletes a copy that stays.
func dropRestore(intentPath, nextDir string) error {
	if err := sandbox.RemoveWithRetry(intentPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return sandbox.NewExitError(sandbox.ExitStateIO, "remove restore intent journal", err)
	}
	syncDir(filepath.Dir(intentPath))
	_ = sandbox.RemoveAllWithRetry(nextDir)
	return nil
}

// ReconcileRestoreIntent completes or rolls back an interrupted snapshot
// restore recorded in <instDir>/restore.intent.json. Callers MUST hold
// Tier 2 instance.lock for instDir.
func ReconcileRestoreIntent(instDir string) error {
	intentPath := filepath.Join(instDir, "restore.intent.json")
	intent, err := sandbox.ReadRestoreIntent(intentPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	prevDir, err := resolveIntentDir(instDir, intent.PrevDir, "data.prev-")
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "invalid prev_dir in restore.intent.json", err)
	}
	nextDir, err := resolveIntentDir(instDir, intent.NextDir, "data.next-")
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "invalid next_dir in restore.intent.json", err)
	}
	dataDir := filepath.Join(instDir, "data")

	dataExists, err := pathExists(dataDir)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("stat %q during restore reconciliation", dataDir), err)
	}
	prevExists, err := pathExists(prevDir)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("stat %q during restore reconciliation", prevDir), err)
	}
	nextExists, err := pathExists(nextDir)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("stat %q during restore reconciliation", nextDir), err)
	}

	switch {
	case !dataExists && prevExists:
		// Crashed between Step 5a and Step 5b: roll back prev -> data with zero data loss.
		if err := sandbox.RenameWithRetry(prevDir, dataDir); err != nil {
			return sandbox.NewExitError(sandbox.ExitStateIO, fmt.Sprintf("roll back %q -> %q during restore reconciliation", prevDir, dataDir), err)
		}
		syncDir(instDir)
		return dropRestore(intentPath, nextDir)

	case dataExists && prevExists:
		// Crashed between Step 5b and Step 5e (swap committed): finalize instance.json,
		// remove restore.intent.json, and ONLY THEN delete prev.
		if err := finalizeRestoredMetadata(instDir, intent); err != nil {
			return err
		}
		if err := sandbox.RemoveWithRetry(intentPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return sandbox.NewExitError(sandbox.ExitStateIO, "remove restore intent journal after forward commit", err)
		}
		syncDir(instDir)
		// The restore is done. What can't be deleted now is left to prune.
		_ = sandbox.RemoveAllWithRetry(prevDir)
		if nextExists {
			_ = sandbox.RemoveAllWithRetry(nextDir)
		}
		return nil

	case dataExists && !prevExists && nextExists:
		// Crashed before Step 5a: live data/ was untouched; remove stale next and intent.
		return dropRestore(intentPath, nextDir)

	case dataExists && !prevExists && !nextExists:
		// Crashed after Step 5b when prior data/ was absent (or after Step 5e):
		// finalize instance.json and runtime state before removing intent.
		if err := finalizeRestoredMetadata(instDir, intent); err != nil {
			return err
		}
		if err := sandbox.RemoveWithRetry(intentPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return sandbox.NewExitError(sandbox.ExitStateIO, "remove restore intent journal after metadata commit", err)
		}
		syncDir(instDir)
		return nil

	default:
		return sandbox.NewExitError(
			sandbox.ExitStateIO,
			fmt.Sprintf("cannot reconcile restore intent in %q: both data/ and %q are missing", instDir, intent.PrevDir),
			nil,
		)
	}
}

func finalizeRestoredMetadata(instDir string, intent sandbox.RestoreIntent) error {
	instPath := filepath.Join(instDir, "instance.json")
	if inst, rerr := sandbox.ReadInstance(instPath); rerr == nil {
		inst.ActiveSnapshot = intent.SnapshotName
		inst.Provenance = intent.Provenance
		inst.UpdatedAt = time.Now().UTC()
		if err := sandbox.WriteInstance(instPath, inst); err != nil {
			return err
		}
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return rerr
	}

	rtPath := filepath.Join(instDir, "runtime.json")
	if rt, rerr := sandbox.ReadRuntimeState(rtPath); rerr == nil && rt.State == sandbox.StateCrashed {
		cleanStopped := stoppedRuntimeState(rt, filepath.Join(instDir, "data"), time.Now().UTC())
		if err := sandbox.WriteRuntimeState(rtPath, cleanStopped); err != nil {
			return err
		}
	} else if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return rerr
	}
	return nil
}

// ReconcileRestoreIntent delegates to the package-level reconciliation routine.
func (m *Manager) ReconcileRestoreIntent(instDir string) error {
	return ReconcileRestoreIntent(instDir)
}

// List returns metadata for all committed snapshots under <instDir>/snapshots,
// sorted by creation time ascending (and name ascending on ties). Staging
// directories are ignored. A snapshot that was being replaced when the command was
// killed is listed: the next Save, Restore or Remove puts it back.
func List(instDir string) ([]sandbox.SnapshotMeta, error) {
	snapsDir := filepath.Join(instDir, "snapshots")
	// Without the lock another command can move folders between the steps.
	var list []sandbox.SnapshotMeta
	for range 10 {
		var moved bool
		var err error
		if list, moved, err = listOnce(snapsDir); err != nil {
			return nil, err
		}
		if !moved {
			break
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].CreatedAt.Equal(list[j].CreatedAt) {
			return list[i].CreatedAt.Before(list[j].CreatedAt)
		}
		return list[i].Name < list[j].Name
	})
	return list, nil
}

// listOnce also reports whether a folder has disappeared while it was read.
func listOnce(snapsDir string) (list []sandbox.SnapshotMeta, moved bool, err error) {
	entries, err := readSnapshotsDir(snapsDir)
	if err != nil {
		return nil, false, err
	}
	listed := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		metaPath := filepath.Join(snapsDir, name, "snapshot.json")
		meta, err := sandbox.ReadSnapshotMeta(metaPath)
		if errors.Is(err, os.ErrNotExist) {
			if there, serr := pathExists(filepath.Join(snapsDir, name)); serr == nil && !there {
				moved = true
				continue
			}
			// It may have got its new content just now.
			meta, err = sandbox.ReadSnapshotMeta(metaPath)
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("snapshot %q is missing snapshot.json", name), err)
		}
		if err != nil {
			return nil, false, err
		}
		list = append(list, meta)
		listed[name] = true
	}
	found, movedOld := replacedSnapshots(snapsDir, entries)
	for name, dirs := range found {
		if !listed[name] {
			list = append(list, dirs[0].meta)
		}
	}
	return list, moved || movedOld, nil
}

func readSnapshotsDir(snapsDir string) ([]os.DirEntry, error) {
	entries, err := os.ReadDir(snapsDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("read snapshots directory %q", snapsDir), err)
	}
	return entries, nil
}

// List returns all committed snapshots for the given instance directory.
func (m *Manager) List(instDir string) ([]sandbox.SnapshotMeta, error) {
	return List(instDir)
}

// Remove deletes a named snapshot under Tier 2 instance.lock. Because
// snapshots are independent CoW clones (not delta chains), removing the
// currently active snapshot is permitted and atomically clears
// instance.json ActiveSnapshot. Missing snapshots fail with ExitRuntime (1).
func (m *Manager) Remove(ctx context.Context, inst sandbox.Instance, snapName string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandbox.ValidateSnapshotName(snapName); err != nil {
		return err
	}
	if strings.TrimSpace(inst.ID) == "" {
		return sandbox.NewExitError(sandbox.ExitUsage, "sandbox ID must not be empty", nil)
	}

	instDir := m.Layout.InstanceDir(inst.ID)
	lock, err := flock.Acquire(ctx, m.Layout.InstanceLockPath(inst.ID))
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "acquire sandbox lock for snapshot removal", err)
	}
	_ = lock.WriteHolderInfo(os.Getpid())
	defer func() { _ = lock.Release() }()

	if err := ReconcileRestoreIntent(instDir); err != nil {
		return err
	}
	if err := RecoverReplaced(instDir); err != nil {
		return err
	}

	instPath := m.Layout.InstanceJSONPath(inst.ID)
	instOnDisk := false
	if onDisk, rerr := sandbox.ReadInstance(instPath); rerr == nil {
		inst = onDisk
		instOnDisk = true
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return rerr
	}

	snapDir := m.Layout.SnapshotDir(inst.ID, snapName)
	if _, serr := os.Lstat(snapDir); serr != nil {
		if errors.Is(serr, os.ErrNotExist) {
			return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("snapshot %q does not exist for sandbox %q", snapName, inst.Name), serr).Because(sandbox.ReasonNotFound)
		}
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("stat snapshot %q", snapName), serr)
	}

	suffix, err := randomHex(6)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "generate snapshot removal suffix", err)
	}
	deleted := filepath.Join(m.Layout.SnapshotsDir(inst.ID), stagingDeleted+suffix)
	if err := sandbox.RenameWithRetry(snapDir, deleted); err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("stage snapshot %q for removal", snapName), err)
	}

	if instOnDisk && inst.ActiveSnapshot == snapName {
		inst.ActiveSnapshot = ""
		inst.UpdatedAt = time.Now().UTC()
		if err := sandbox.WriteInstance(instPath, inst); err != nil && m.Warn != nil {
			m.Warn(fmt.Sprintf("snapshot %q is deleted, but sandbox %q still names it as its active snapshot: %v", snapName, inst.Name, err))
		}
	}

	m.warnUndeleted(sandbox.RemoveAllWithRetry(deleted))
	syncDir(m.Layout.SnapshotsDir(inst.ID))
	return nil
}

func (m *Manager) resolveRuntimeState(ctx context.Context, inst sandbox.Instance) (sandbox.RuntimeState, bool, error) {
	if m.Status != nil {
		rt, err := m.Status(ctx, inst)
		if err != nil {
			return sandbox.RuntimeState{}, false, err
		}
		if rt.State == "" || rt.State == sandbox.StateAbsent {
			return sandbox.RuntimeState{}, false, nil
		}
		return rt, true, nil
	}

	rt, exists, err := readOptionalRuntimeState(m.Layout.RuntimeJSONPath(inst.ID))
	if err != nil || !exists {
		return rt, exists, err
	}
	if rt.State == sandbox.StateRunning && rt.DBPID > 0 {
		if !procinfo.Running(rt.DBPID, rt.DBStartID, m.Layout.DataDir(inst.ID)) {
			rt.State = sandbox.StateCrashed
			if rt.LastCrashSummary == "" {
				rt.LastCrashSummary = fmt.Sprintf("database process %d is no longer alive", rt.DBPID)
			}
		}
	}
	return rt, true, nil
}

func stoppedRuntimeState(prev sandbox.RuntimeState, dataDir string, now time.Time) sandbox.RuntimeState {
	host := prev.Host
	if host == "" {
		host = "127.0.0.1"
	}
	if dataDir == "" {
		dataDir = prev.DataDir
	}
	return sandbox.RuntimeState{
		SchemaVersion: sandbox.StateSchemaVersion,
		State:         sandbox.StateStopped,
		Host:          host,
		Port:          prev.Port,
		DataDir:       dataDir,
		StoppedAt:     now,
	}
}

func readOptionalRuntimeState(path string) (sandbox.RuntimeState, bool, error) {
	rt, err := sandbox.ReadRuntimeState(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sandbox.RuntimeState{}, false, nil
		}
		return sandbox.RuntimeState{}, false, err
	}
	return rt, true, nil
}

func resolveIntentDir(instDir, dirField, expectedPrefix string) (string, error) {
	if strings.TrimSpace(dirField) == "" {
		return "", errors.New("empty directory field")
	}
	if expectedPrefix == "" {
		return "", errors.New("empty expected prefix")
	}

	cleanInst := filepath.Clean(instDir)
	var base, resolved string
	if filepath.IsAbs(dirField) {
		cleaned := filepath.Clean(dirField)
		parent := filepath.Dir(cleaned)
		if !samePathDir(parent, cleanInst) {
			return "", fmt.Errorf("path %q escapes sandbox directory %q", dirField, cleanInst)
		}
		base = filepath.Base(cleaned)
		resolved = cleaned
	} else {
		if strings.ContainsAny(dirField, `/\`) || dirField == "." || dirField == ".." {
			return "", fmt.Errorf("unsafe relative directory name %q", dirField)
		}
		base = dirField
		resolved = filepath.Join(cleanInst, base)
	}

	// Enforce exact case-sensitive staging prefix ("data.prev-" or "data.next-")
	// with a non-empty suffix, rejecting "DATA", "snapshots", "logs",
	// "credentials.json", or swapped prev/next prefixes.
	if !strings.HasPrefix(base, expectedPrefix) || len(base) <= len(expectedPrefix) {
		return "", fmt.Errorf("intent directory %q must start with %q and include a unique suffix", base, expectedPrefix)
	}
	if strings.EqualFold(base, "data") || strings.ContainsAny(base, `/\:`) {
		return "", fmt.Errorf("unsafe intent directory name %q", base)
	}

	// Reject symlinks, reparse points, and non-directory files if target exists.
	if info, err := os.Lstat(resolved); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeIrregular != 0 {
			return "", fmt.Errorf("refusing symlink or reparse point at intent path %q", resolved)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("intent target %q is not a directory", resolved)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("lstat intent path %q: %w", resolved, err)
	}

	return resolved, nil
}

func samePathDir(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.ToSlash(ca), filepath.ToSlash(cb))
	}
	return ca == cb
}

func pathExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}
