package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
)

// verifiedMarker is the .verified file. It is written after everything is
// unpacked: a folder without it is not an engine and may be deleted.
type verifiedMarker struct {
	SchemaVersion int       `json:"schema_version"`
	Key           string    `json:"key"`
	Family        string    `json:"family"`
	Version       string    `json:"version"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	SHA256        string    `json:"sha256"`
	VerifiedAt    time.Time `json:"verified_at"`
	// StartChecked is set once the server program ran on this machine.
	StartChecked bool         `json:"start_checked"`
	Files        []engineFile `json:"files"`
}

type engineFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
	Link   string `json:"link,omitempty"`
}

func readMarker(dir string) (verifiedMarker, bool) {
	var marker verifiedMarker
	data, err := os.ReadFile(filepath.Join(dir, verifiedSentinelName))
	if err != nil || json.Unmarshal(data, &marker) != nil {
		return verifiedMarker{}, false
	}
	return marker, marker.Family != "" && marker.Version != "" && marker.OS != "" && marker.Arch != ""
}

func writeMarker(dir string, marker verifiedMarker) error {
	data, err := json.MarshalIndent(marker, "", " ")
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "encode .verified sentinel", err)
	}
	if err := sandbox.AtomicWriteFile(filepath.Join(dir, verifiedSentinelName), append(data, '\n'), 0o644); err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "write .verified sentinel", err)
	}
	return nil
}

// listEngineFiles returns every file and link of a freshly unpacked engine.
func listEngineFiles(ctx context.Context, dir string) ([]engineFile, error) {
	var files []engineFile
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		f := engineFile{Path: filepath.ToSlash(rel)}
		if d.Type()&fs.ModeSymlink != 0 {
			f.Link, err = os.Readlink(p)
		} else {
			f.Size, f.SHA256, err = hashFile(ctx, p)
		}
		files = append(files, f)
		return err
	})
	return files, err
}

func hashFile(ctx context.Context, path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, ctxReader{ctx, f})
	return n, hex.EncodeToString(h.Sum(nil)), err
}

// engineDamage compares an unpacked engine with its file list and names what is
// missing or changed, or returns "". It compares sizes, and with full also the
// content of every file.
func engineDamage(ctx context.Context, dir string, marker verifiedMarker, full bool) (string, error) {
	if full && len(marker.Files) == 0 {
		return "its file list is missing", nil
	}
	var bad []string
	for _, want := range marker.Files {
		p := filepath.Join(dir, filepath.FromSlash(want.Path))
		fi, err := os.Lstat(p)
		if err != nil {
			bad = append(bad, want.Path+" is missing")
			continue
		}
		same := fi.Mode().IsRegular() && fi.Size() == want.Size
		if want.Link != "" {
			target, err := os.Readlink(p)
			same = err == nil && target == want.Link
		} else if same && full {
			_, sum, err := hashFile(ctx, p)
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			same = err == nil && sum == want.SHA256
		}
		if !same {
			bad = append(bad, want.Path+" has changed")
		}
	}
	if _, ok := locateServerBinaryForOS(dir, marker.Family, marker.OS); !ok && len(bad) == 0 {
		bad = append(bad, "the server program is missing")
	}
	if len(bad) > 3 {
		bad = append(bad[:3], fmt.Sprintf("%d more files", len(bad)-3))
	}
	return strings.Join(bad, ", "), nil
}

// ensureStarts runs checkStart for an engine that did not pass it yet, that lost
// a library since (after an upgrade of the Linux distribution), or whose client
// lacks one: the user may have installed it by now.
func (m *Manager) ensureStarts(ctx context.Context, dir string, marker verifiedMarker) error {
	if marker.StartChecked {
		serverBin, _ := locateServerBinaryForOS(dir, marker.Family, marker.OS)
		clientBin, hasClient := locateClientBinaryForOS(dir, marker.Family, marker.OS)
		if marker.OS != runtime.GOOS || !librariesMissing(ctx, serverBin) && !(hasClient && librariesMissing(ctx, clientBin)) {
			return nil
		}
	}
	lock, err := m.lockEngine(ctx, filepath.Base(dir))
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	return m.checkStart(ctx, dir)
}

// EnsureClientStarts does the same for the engine in the cache that clientBin
// belongs to. Other clients need nothing from dbbox.
func (m *Manager) EnsureClientStarts(ctx context.Context, clientBin string) error {
	dir := basedirFromBinaryPath(clientBin)
	marker, ok := readMarker(dir)
	if !ok {
		return nil
	}
	return m.ensureStarts(ctx, dir, marker)
}

// checkStart makes sure that the server program of a downloaded engine runs on
// this machine. When it does not (a missing library, a slow virus scanner) the
// engine stays, so the next try needs no download. The caller holds the engine
// lock.
func (m *Manager) checkStart(ctx context.Context, dir string) error {
	marker, ok := readMarker(dir)
	if !ok || marker.OS != runtime.GOOS || marker.Arch != runtime.GOARCH {
		return nil
	}
	serverBin, _ := locateServerBinaryForOS(dir, marker.Family, marker.OS)
	clientBin, _ := locateClientBinaryForOS(dir, marker.Family, marker.OS)
	if err := m.prepareLibraries(ctx, dir, serverBin, clientBin); err != nil {
		return err
	}
	probe, err := probeBinaryVersion(ctx, serverBin)
	if err != nil {
		return err
	}
	if probe.Family != marker.Family {
		return sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("engine family mismatch: expected %s, %q reported %s (%s)", marker.Family, serverBin, probe.Family, probe.Version),
			nil,
		)
	}
	if marker.StartChecked {
		return nil
	}
	marker.StartChecked = true
	return writeMarker(dir, marker)
}

func (m *Manager) lockEngine(ctx context.Context, key string) (*flock.FileLock, error) {
	lock, ok, err := flock.TryAcquire(m.Layout.EngineLockPath(key))
	if err == nil && !ok {
		m.notef("Waiting for another process that installs %s", key)
		lock, err = flock.Acquire(ctx, m.Layout.EngineLockPath(key))
	}
	if err != nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("acquire engine cache lock for %s", key), err)
	}
	_ = lock.WriteHolderInfo(os.Getpid())
	return lock, nil
}

// renameEngine renames an engine folder that is going to be deleted. On Windows it fails
// while a file in it is open or a server runs from it.
func renameEngine(dir, to string) error {
	marker, _ := readMarker(dir)
	server, _ := locateServerBinaryForOS(dir, marker.Family, marker.OS)
	return sandbox.RetryWhileInUse(func() error {
		// Windows 11 renames the folder although a program runs from it.
		if err := sandbox.CheckProgramIdle(server); err != nil {
			return err
		}
		return os.Rename(dir, to)
	})
}

// clearEngineDir removes what is left of an earlier install.
func clearEngineDir(dir string) error {
	if _, err := os.Lstat(dir); err != nil {
		return nil
	}
	if _, complete := readMarker(dir); complete {
		// A server may still run from here. On Windows this stops before anything is
		// deleted then.
		suffix, err := randomHex(6)
		if err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, "generate folder name", err)
		}
		aside := dir + ".tmp-" + suffix
		if err := renameEngine(dir, aside); err != nil {
			return sandbox.NewExitErrorWithHint(
				sandbox.ExitRuntime,
				fmt.Sprintf("cannot replace the damaged engine %q", dir),
				"stop the sandboxes that use it and run the command again",
				err,
			)
		}
		dir = aside
	}
	if err := sandbox.RemoveAllWithRetry(dir); err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("clean stale engine directory %q", dir), err)
	}
	return nil
}
