package sandbox

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// StateSchemaVersion is the current on-disk JSON schema version.
const StateSchemaVersion = 1

var instanceIDPattern = regexp.MustCompile(`^[a-z0-9]{8}$`)

const (
	// Lowercase 32-character alphabet (power of 2 for zero modulo bias).
	idAlphabet = "abcdefghijklmnopqrstuvwxyz234567"
	idLength   = 8
)

// GenerateID returns an 8-character lowercase alphanumeric instance ID
// generated from crypto/rand.
func GenerateID() (string, error) {
	var raw [idLength]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate instance ID: %w", err)
	}
	out := make([]byte, idLength)
	for i, b := range raw {
		out[i] = idAlphabet[b&31]
	}
	return string(out), nil
}

// GenerateSecretHex returns a 32-character lowercase hex string (128 bits of
// entropy from crypto/rand).
func GenerateSecretHex() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate secret hex: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// GenerateCredentials generates fresh 128-bit hex passwords for pm_admin,
// pm_rw, and pm_ro.
func GenerateCredentials() (Credentials, error) {
	adminPwd, err := GenerateSecretHex()
	if err != nil {
		return Credentials{}, err
	}
	rwPwd, err := GenerateSecretHex()
	if err != nil {
		return Credentials{}, err
	}
	roPwd, err := GenerateSecretHex()
	if err != nil {
		return Credentials{}, err
	}
	return Credentials{
		SchemaVersion: StateSchemaVersion,
		AdminUser:     "pm_admin",
		AdminPassword: adminPwd,
		RWUser:        "pm_rw",
		RWPassword:    rwPwd,
		ROUser:        "pm_ro",
		ROPassword:    roPwd,
	}, nil
}

// ReadNamesRegistry reads names.json, preserving os.ErrNotExist when absent
// and returning ExitRuntime (1) on malformed JSON or I/O errors.
func ReadNamesRegistry(path string) (NamesRegistry, error) {
	var reg NamesRegistry
	if err := readJSONState(path, "names registry", &reg); err != nil {
		return NamesRegistry{}, err
	}
	if reg.Names == nil {
		reg.Names = make(map[string]string)
	}
	return reg, nil
}

// WriteNamesRegistry atomically persists names.json, returning ExitStateIO (6)
// on fatal persistence failure.
func WriteNamesRegistry(path string, reg NamesRegistry) error {
	if reg.SchemaVersion == 0 {
		reg.SchemaVersion = StateSchemaVersion
	}
	if reg.Names == nil {
		reg.Names = make(map[string]string)
	}
	return writeJSONState(path, "names registry", reg, false)
}

// ReadPortsRegistry reads ports.json, preserving os.ErrNotExist when absent
// and returning ExitRuntime (1) on malformed JSON or I/O errors.
func ReadPortsRegistry(path string) (PortsRegistry, error) {
	var reg PortsRegistry
	if err := readJSONState(path, "ports registry", &reg); err != nil {
		return PortsRegistry{}, err
	}
	if reg.Ports == nil {
		reg.Ports = make(map[int]PortReservation)
	}
	return reg, nil
}

// WritePortsRegistry atomically persists ports.json, returning ExitStateIO (6)
// on fatal persistence failure.
func WritePortsRegistry(path string, reg PortsRegistry) error {
	if reg.SchemaVersion == 0 {
		reg.SchemaVersion = StateSchemaVersion
	}
	if reg.Ports == nil {
		reg.Ports = make(map[int]PortReservation)
	}
	return writeJSONState(path, "ports registry", reg, false)
}

// ReadInstance reads instance.json, preserving os.ErrNotExist when absent and
// returning ExitRuntime (1) on malformed JSON or I/O errors.
func ReadInstance(path string) (Instance, error) {
	var inst Instance
	if err := readJSONState(path, "instance metadata", &inst); err != nil {
		return Instance{}, err
	}
	return inst, nil
}

// WriteInstance atomically persists instance.json with owner-only permissions
// (protecting OwnerID), returning ExitStateIO (6) on fatal persistence failure.
func WriteInstance(path string, inst Instance) error {
	if inst.SchemaVersion == 0 {
		inst.SchemaVersion = StateSchemaVersion
	}
	return writeJSONState(path, "instance metadata", inst, true)
}

// ReadRuntimeState reads runtime.json, preserving os.ErrNotExist when absent
// and returning ExitRuntime (1) on malformed JSON or I/O errors.
func ReadRuntimeState(path string) (RuntimeState, error) {
	var rt RuntimeState
	if err := readJSONState(path, "runtime state", &rt); err != nil {
		return RuntimeState{}, err
	}
	return rt, nil
}

// WriteRuntimeState atomically persists runtime.json, returning ExitStateIO (6)
// on fatal persistence failure.
func WriteRuntimeState(path string, rt RuntimeState) error {
	if rt.SchemaVersion == 0 {
		rt.SchemaVersion = StateSchemaVersion
	}
	return writeJSONState(path, "runtime state", rt, false)
}

// ReadCredentials reads owner-only credentials.json, preserving os.ErrNotExist
// when absent and returning ExitRuntime (1) on malformed JSON or I/O errors.
func ReadCredentials(path string) (Credentials, error) {
	var creds Credentials
	if err := readJSONState(path, "credentials", &creds); err != nil {
		return Credentials{}, err
	}
	return creds, nil
}

// WriteCredentials atomically persists credentials.json with owner-only
// permissions, returning ExitStateIO (6) on fatal persistence failure.
func WriteCredentials(path string, creds Credentials) error {
	if creds.SchemaVersion == 0 {
		creds.SchemaVersion = StateSchemaVersion
	}
	return writeJSONState(path, "credentials", creds, true)
}

// ReadControlToken reads the owner-only ctrl.token secret file.
func ReadControlToken(path string) (string, error) {
	return readSecretTextFile(path, "control token")
}

// WriteControlToken atomically persists ctrl.token with owner-only permissions.
func WriteControlToken(path string, token string) error {
	return writeSecretTextFile(path, "control token", token)
}

// ReadOwnerID reads the owner-only owner.id token file.
func ReadOwnerID(path string) (string, error) {
	return readSecretTextFile(path, "owner ID")
}

// WriteOwnerID atomically persists owner.id with owner-only permissions.
func WriteOwnerID(path string, ownerID string) error {
	return writeSecretTextFile(path, "owner ID", ownerID)
}

// ReadRestoreIntent reads restore.intent.json, preserving os.ErrNotExist when
// absent and returning ExitRuntime (1) on malformed JSON or I/O errors.
func ReadRestoreIntent(path string) (RestoreIntent, error) {
	var intent RestoreIntent
	if err := readJSONState(path, "restore intent", &intent); err != nil {
		return RestoreIntent{}, err
	}
	return intent, nil
}

// WriteRestoreIntent atomically persists restore.intent.json, returning
// ExitStateIO (6) on fatal persistence failure.
func WriteRestoreIntent(path string, intent RestoreIntent) error {
	if intent.SchemaVersion == 0 {
		intent.SchemaVersion = StateSchemaVersion
	}
	return writeJSONState(path, "restore intent", intent, false)
}

// ReadSnapshotMeta reads snapshots/<name>/snapshot.json, preserving
// os.ErrNotExist when absent and returning ExitRuntime (1) on malformed JSON
// or I/O errors.
func ReadSnapshotMeta(path string) (SnapshotMeta, error) {
	var meta SnapshotMeta
	if err := readJSONState(path, "snapshot metadata", &meta); err != nil {
		return SnapshotMeta{}, err
	}
	return meta, nil
}

// WriteSnapshotMeta atomically persists snapshots/<name>/snapshot.json,
// returning ExitStateIO (6) on fatal persistence failure.
func WriteSnapshotMeta(path string, meta SnapshotMeta) error {
	if meta.SchemaVersion == 0 {
		meta.SchemaVersion = StateSchemaVersion
	}
	return writeJSONState(path, "snapshot metadata", meta, false)
}

func readJSONState(path, label string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read %s %q: %w", label, path, err)
		}
		return NewExitError(ExitRuntime, fmt.Sprintf("read %s %q", label, path), err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return NewExitError(ExitRuntime, fmt.Sprintf("malformed JSON in %s %q: expected JSON object", label, path), nil)
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return NewExitError(ExitRuntime, fmt.Sprintf("malformed JSON in %s %q", label, path), err)
	}
	return nil
}

func writeJSONState(path, label string, src any, ownerOnly bool) error {
	data, err := json.MarshalIndent(src, "", "  ")
	if err != nil {
		return NewExitError(ExitStateIO, fmt.Sprintf("encode %s %q", label, path), err)
	}
	data = append(data, '\n')

	if ownerOnly {
		if err := AtomicWriteOwnerFile(path, data); err != nil {
			return NewExitError(ExitStateIO, fmt.Sprintf("persist %s %q", label, path), err)
		}
		return nil
	}
	if err := AtomicWriteFile(path, data, 0o600); err != nil {
		return NewExitError(ExitStateIO, fmt.Sprintf("persist %s %q", label, path), err)
	}
	return nil
}

func readSecretTextFile(path, label string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("read %s %q: %w", label, path, err)
		}
		return "", NewExitError(ExitRuntime, fmt.Sprintf("read %s %q", label, path), err)
	}
	val := strings.TrimSpace(string(data))
	if val == "" {
		return "", NewExitError(ExitRuntime, fmt.Sprintf("empty or malformed %s in %q", label, path), nil)
	}
	return val, nil
}

func writeSecretTextFile(path, label, value string) error {
	val := strings.TrimSpace(value)
	if val == "" {
		return NewExitError(ExitStateIO, fmt.Sprintf("refusing to persist empty %s to %q", label, path), nil)
	}
	if err := AtomicWriteOwnerFile(path, []byte(val+"\n")); err != nil {
		return NewExitError(ExitStateIO, fmt.Sprintf("persist %s %q", label, path), err)
	}
	return nil
}

// CheckProjectDirCollision compares existing.ProjectDir and cwd after path
// canonicalization, returning ExitUsage (2) with a --name hint if an implicitly
// named sandbox collides across different project directories.
func CheckProjectDirCollision(existing Instance, cwd string) error {
	const hint = "pass --name <unique-name> to create a separate sandbox"
	if strings.TrimSpace(existing.ProjectDir) == "" || strings.TrimSpace(cwd) == "" {
		return NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("sandbox name %q collides with an existing instance from another directory", existing.Name),
			hint,
			nil,
		)
	}
	canonExisting := canonicalizeDir(existing.ProjectDir)
	canonCWD := canonicalizeDir(cwd)

	equal := canonExisting == canonCWD
	if runtime.GOOS == "windows" {
		equal = strings.EqualFold(canonExisting, canonCWD)
	}
	if !equal {
		return NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("sandbox name %q is already registered for project directory %q (current directory is %q)", existing.Name, existing.ProjectDir, cwd),
			hint,
			nil,
		)
	}
	return nil
}

func canonicalizeDir(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = filepath.Clean(dir)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(abs)
}

// PruneDanglingNames removes entries from names.json whose corresponding
// <inst>/instance.json does not exist, returning the sorted list of pruned names.
func PruneDanglingNames(layout Layout) ([]string, error) {
	namesPath := layout.NamesPath()
	reg, err := ReadNamesRegistry(namesPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	var pruned []string
	for name, id := range reg.Names {
		if !instanceIDPattern.MatchString(id) {
			pruned = append(pruned, name)
			continue
		}
		_, statErr := os.Stat(layout.InstanceJSONPath(id))
		if errors.Is(statErr, os.ErrNotExist) {
			pruned = append(pruned, name)
		} else if statErr != nil {
			return nil, NewExitError(ExitRuntime, fmt.Sprintf("check instance metadata for %q (%s)", name, id), statErr)
		}
	}

	if len(pruned) == 0 {
		return nil, nil
	}
	sort.Strings(pruned)
	for _, name := range pruned {
		delete(reg.Names, name)
	}
	if err := WriteNamesRegistry(namesPath, reg); err != nil {
		return nil, err
	}
	return pruned, nil
}
