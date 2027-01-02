package supervisor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
	"github.com/ProdMask/dbbox/internal/sandbox/procinfo"
)

// TrashPrefix starts the name of an instance folder that is being deleted.
const TrashPrefix = ".trash-"

// RemoveInstance deletes the folder of instance id, its names and its port
// reservations. No other code deletes an instance folder.
//
// The caller holds lock, the instance lock of id, and has stopped the server.
// RemoveInstance releases the lock in every case. On an error nothing was
// deleted. warning tells what stayed behind after a successful removal.
func RemoveInstance(ctx context.Context, layout sandbox.Layout, id string, lock *flock.FileLock) (warning string, err error) {
	defer func() { _ = lock.Release() }()

	instDir := layout.InstanceDir(id)
	if err := checkRemovable(layout, id); err != nil {
		return "", err
	}

	// It says where the sockets are, if it can be read.
	rt, _ := sandbox.LoadRuntimeState(layout, id)

	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "generate trash folder name", err)
	}
	trash := filepath.Join(filepath.Dir(instDir), TrashPrefix+id+"-"+hex.EncodeToString(rnd[:]))
	if err := sandbox.RenameWithRetry(instDir, trash); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("sandbox folder %q is in use by another program, nothing was deleted", instDir),
			"close the program that has a file in this folder open and repeat",
			err,
		).Because(sandbox.ReasonBusy)
	}
	for _, path := range layout.SocketFiles(id, rt.Socket, rt.ControlEndpoint) {
		removeSocketFiles(path)
	}
	// The names and ports need the global lock, which comes before this one.
	_ = lock.Release()

	var warnings []string
	forgetErr := forgetInstance(ctx, layout, id)
	if err := RemoveTrash(trash); err != nil {
		warnings = append(warnings, fmt.Sprintf("some files could not be deleted, 'prune' removes them later: %v", err))
	}
	if forgetErr != nil {
		forgetErr = forgetInstance(ctx, layout, id) // a disk that was full has room now
	}
	if forgetErr != nil {
		warnings = append(warnings, fmt.Sprintf("the name or port of the removed sandbox %s stays registered: %v", id, forgetErr))
	}
	return strings.Join(warnings, "; "), nil
}

// checkRemovable refuses an instance folder that isn't what id stands for, or
// that a server still uses.
func checkRemovable(layout sandbox.Layout, id string) error {
	if !sandbox.IsInstanceID(id) {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("invalid sandbox ID %q", id), nil)
	}
	// A damaged instance.json or runtime.json is no reason to refuse.
	if _, err := sandbox.LoadInstance(layout, id); errors.Is(err, sandbox.ErrNewerState) || errors.Is(err, sandbox.ErrWrongInstance) {
		return err
	}
	rt, err := sandbox.LoadRuntimeState(layout, id)
	if errors.Is(err, sandbox.ErrNewerState) {
		return err
	}
	if err == nil && procinfo.IsAlive(rt.DBPID, rt.DBStartID) {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("database server (process %d) still uses sandbox folder %q", rt.DBPID, layout.InstanceDir(id)), nil)
	}
	if err := procinfo.ProbeDataDir(layout.DataDir(id)); err != nil {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("a server still uses sandbox folder %q, nothing was deleted", layout.InstanceDir(id)),
			"stop that server first",
			err,
		)
	}
	return nil
}

// RemoveTrash deletes a folder that RemoveInstance has renamed.
func RemoveTrash(trash string) error {
	// The server gets this folder without write permission.
	_ = os.Chmod(filepath.Join(trash, "empty"), 0o700)
	return sandbox.RemoveAllWithRetry(trash)
}

// forgetInstance removes the names and port reservations of id.
func forgetInstance(ctx context.Context, layout sandbox.Layout, id string) error {
	glock, err := flock.Acquire(ctx, layout.GlobalLockPath())
	if err != nil {
		return err
	}
	defer func() { _ = glock.Release() }()
	_ = glock.WriteHolderInfo(os.Getpid())

	names, err := sandbox.ReadNamesRegistry(layout.NamesPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	registered := len(names.Names)
	for name, nameID := range names.Names {
		if nameID == id {
			delete(names.Names, name)
		}
	}
	if len(names.Names) != registered {
		if err := sandbox.WriteNamesRegistry(layout.NamesPath(), names); err != nil {
			return err
		}
	}

	ports, err := readOrInitPortsRegistry(layout.PortsPath())
	if err != nil {
		return err
	}
	reserved := len(ports.Ports)
	for num, res := range ports.Ports {
		if res.InstanceID == id {
			delete(ports.Ports, num)
		}
	}
	if len(ports.Ports) == reserved {
		return nil
	}
	return sandbox.WritePortsRegistry(layout.PortsPath(), ports)
}

// removeEphemeral deletes an instance whose server has just ended.
func (m *Manager) removeEphemeral(id string) {
	lock, err := flock.Acquire(context.Background(), m.Layout.InstanceLockPath(id))
	if err != nil {
		return
	}
	_ = lock.WriteHolderInfo(os.Getpid())
	_, _ = RemoveInstance(context.Background(), m.Layout, id, lock)
}
