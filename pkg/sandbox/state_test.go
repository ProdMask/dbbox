package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestGenerateIDAndSecrets(t *testing.T) {
	idRe := regexp.MustCompile(`^[a-z0-9]{8}$`)
	hexRe := regexp.MustCompile(`^[0-9a-f]{32}$`)

	seenIDs := make(map[string]struct{}, 64)
	for range 64 {
		id, err := GenerateID()
		if err != nil {
			t.Fatalf("GenerateID failed: %v", err)
		}
		if !idRe.MatchString(id) {
			t.Fatalf("GenerateID returned invalid ID %q", id)
		}
		seenIDs[id] = struct{}{}
	}
	if len(seenIDs) < 60 {
		t.Fatalf("GenerateID showed unexpected collisions: %d unique out of 64", len(seenIDs))
	}

	sec, err := GenerateSecretHex()
	if err != nil {
		t.Fatalf("GenerateSecretHex failed: %v", err)
	}
	if !hexRe.MatchString(sec) {
		t.Fatalf("GenerateSecretHex returned %q, want 32 lowercase hex chars", sec)
	}

	creds, err := GenerateCredentials()
	if err != nil {
		t.Fatalf("GenerateCredentials failed: %v", err)
	}
	if creds.AdminUser != "pm_admin" || creds.RWUser != "pm_rw" || creds.ROUser != "pm_ro" {
		t.Fatalf("unexpected credential usernames: %+v", creds)
	}
	for label, pw := range map[string]string{
		"admin": creds.AdminPassword,
		"rw":    creds.RWPassword,
		"ro":    creds.ROPassword,
	} {
		if !hexRe.MatchString(pw) {
			t.Errorf("%s password %q is not 32-char lowercase hex", label, pw)
		}
	}
	if creds.AdminPassword == creds.RWPassword || creds.RWPassword == creds.ROPassword || creds.AdminPassword == creds.ROPassword {
		t.Fatal("generated credentials must have distinct passwords per role")
	}
}

func TestStateReadWriteRoundTripAndErrors(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	// NamesRegistry round-trip.
	namesPath := filepath.Join(dir, "names.json")
	if _, err := ReadNamesRegistry(namesPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing names.json error = %v, want os.ErrNotExist", err)
	}
	namesWant := NamesRegistry{Names: map[string]string{"shop": "k7x9m2qp"}}
	if err := WriteNamesRegistry(namesPath, namesWant); err != nil {
		t.Fatalf("WriteNamesRegistry: %v", err)
	}
	namesGot, err := ReadNamesRegistry(namesPath)
	if err != nil {
		t.Fatalf("ReadNamesRegistry: %v", err)
	}
	if namesGot.SchemaVersion != StateSchemaVersion || namesGot.Names["shop"] != "k7x9m2qp" {
		t.Fatalf("ReadNamesRegistry = %+v", namesGot)
	}

	// PortsRegistry round-trip.
	portsPath := filepath.Join(dir, "ports.json")
	if _, err := ReadPortsRegistry(portsPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing ports.json error = %v, want os.ErrNotExist", err)
	}
	portsWant := PortsRegistry{
		Ports: map[int]PortReservation{
			23102: {Port: 23102, InstanceID: "k7x9m2qp", InstanceName: "shop", ReservedAt: now},
		},
	}
	if err := WritePortsRegistry(portsPath, portsWant); err != nil {
		t.Fatalf("WritePortsRegistry: %v", err)
	}
	portsGot, err := ReadPortsRegistry(portsPath)
	if err != nil {
		t.Fatalf("ReadPortsRegistry: %v", err)
	}
	if portsGot.Ports[23102].InstanceID != "k7x9m2qp" {
		t.Fatalf("ReadPortsRegistry = %+v", portsGot)
	}

	// Instance round-trip.
	instPath := filepath.Join(dir, "instance.json")
	if _, err := ReadInstance(instPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing instance.json error = %v, want os.ErrNotExist", err)
	}
	instWant := Instance{
		ID:         "k7x9m2qp",
		Name:       "shop",
		ProjectDir: dir,
		Engine:     "mysql",
		Version:    "8.4.13",
		Database:   "app",
		LCTN:       1,
		RAM:        "64M",
		Timezone:   "+00:00",
		Provenance: ProvenanceEmpty,
		OwnerID:    "0123456789abcdef0123456789abcdef",
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if err := WriteInstance(instPath, instWant); err != nil {
		t.Fatalf("WriteInstance: %v", err)
	}
	instGot, err := ReadInstance(instPath)
	if err != nil {
		t.Fatalf("ReadInstance: %v", err)
	}
	if instGot.ID != instWant.ID || instGot.Name != instWant.Name || instGot.SchemaVersion != StateSchemaVersion {
		t.Fatalf("ReadInstance = %+v", instGot)
	}

	// RuntimeState round-trip.
	rtPath := filepath.Join(dir, "runtime.json")
	if _, err := ReadRuntimeState(rtPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing runtime.json error = %v, want os.ErrNotExist", err)
	}
	rtWant := RuntimeState{
		State:   StateRunning,
		Host:    "127.0.0.1",
		Port:    23102,
		DBPID:   12345,
		DataDir: filepath.Join(dir, "data"),
	}
	if err := WriteRuntimeState(rtPath, rtWant); err != nil {
		t.Fatalf("WriteRuntimeState: %v", err)
	}
	rtGot, err := ReadRuntimeState(rtPath)
	if err != nil {
		t.Fatalf("ReadRuntimeState: %v", err)
	}
	if rtGot.Port != 23102 || rtGot.State != StateRunning {
		t.Fatalf("ReadRuntimeState = %+v", rtGot)
	}

	// RestoreIntent round-trip.
	intentPath := filepath.Join(dir, "restore.intent.json")
	if _, err := ReadRestoreIntent(intentPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing restore.intent.json error = %v, want os.ErrNotExist", err)
	}
	intentWant := RestoreIntent{
		SnapshotName: "seeded",
		PrevDir:      filepath.Join(dir, "data.prev-1"),
		NextDir:      filepath.Join(dir, "data.next-1"),
		Provenance:   ProvenanceScannedClean,
		CreatedAt:    now,
	}
	if err := WriteRestoreIntent(intentPath, intentWant); err != nil {
		t.Fatalf("WriteRestoreIntent: %v", err)
	}
	intentGot, err := ReadRestoreIntent(intentPath)
	if err != nil {
		t.Fatalf("ReadRestoreIntent: %v", err)
	}
	if intentGot.SnapshotName != "seeded" || intentGot.Provenance != ProvenanceScannedClean {
		t.Fatalf("ReadRestoreIntent = %+v", intentGot)
	}

	// SnapshotMeta round-trip.
	snapMetaPath := filepath.Join(dir, "snapshot.json")
	if _, err := ReadSnapshotMeta(snapMetaPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing snapshot.json error = %v, want os.ErrNotExist", err)
	}
	snapWant := SnapshotMeta{
		Name:       "seeded",
		Note:       "after initial fixtures",
		Engine:     "mysql",
		Version:    "8.4.13",
		LCTN:       1,
		Database:   "app",
		Provenance: ProvenanceScannedClean,
		CoWBackend: "parallel-copy",
		FileCount:  1,
		TotalBytes: 4096,
		Files:      []SnapshotFileEntry{{RelPath: "ibdata1", Size: 4096, HeaderSHA256: "deadbeef"}},
		CreatedAt:  now,
	}
	if err := WriteSnapshotMeta(snapMetaPath, snapWant); err != nil {
		t.Fatalf("WriteSnapshotMeta: %v", err)
	}
	snapGot, err := ReadSnapshotMeta(snapMetaPath)
	if err != nil {
		t.Fatalf("ReadSnapshotMeta: %v", err)
	}
	if snapGot.Name != "seeded" || snapGot.SchemaVersion != StateSchemaVersion || len(snapGot.Files) != 1 {
		t.Fatalf("ReadSnapshotMeta = %+v", snapGot)
	}

	// Secret files (instance.json, credentials.json, ctrl.token, owner.id) with owner-only ACLs.
	credsPath := filepath.Join(dir, "credentials.json")
	credsWant, err := GenerateCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteCredentials(credsPath, credsWant); err != nil {
		t.Fatalf("WriteCredentials: %v", err)
	}
	credsGot, err := ReadCredentials(credsPath)
	if err != nil {
		t.Fatalf("ReadCredentials: %v", err)
	}
	if credsGot != credsWant {
		t.Fatalf("ReadCredentials mismatch: got %+v, want %+v", credsGot, credsWant)
	}

	tokenPath := filepath.Join(dir, "ctrl.token")
	tokenWant, err := GenerateSecretHex()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteControlToken(tokenPath, tokenWant); err != nil {
		t.Fatalf("WriteControlToken: %v", err)
	}
	tokenGot, err := ReadControlToken(tokenPath)
	if err != nil || tokenGot != tokenWant {
		t.Fatalf("ReadControlToken = (%q, %v), want %q", tokenGot, err, tokenWant)
	}

	ownerPath := filepath.Join(dir, "owner.id")
	ownerWant, err := GenerateSecretHex()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteOwnerID(ownerPath, ownerWant); err != nil {
		t.Fatalf("WriteOwnerID: %v", err)
	}
	ownerGot, err := ReadOwnerID(ownerPath)
	if err != nil || ownerGot != ownerWant {
		t.Fatalf("ReadOwnerID = (%q, %v), want %q", ownerGot, err, ownerWant)
	}

	for _, secPath := range []string{instPath, credsPath, tokenPath, ownerPath} {
		if runtime.GOOS == "windows" {
			assertWindowsProtectedOwnerDACL(t, secPath)
		} else {
			fi, err := os.Lstat(secPath)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("secret file %q mode = %04o, want 0600", secPath, fi.Mode().Perm())
			}
		}
	}

	// Malformed JSON -> ExitRuntime (1).
	badJSONPath := filepath.Join(dir, "bad.json")
	for _, payload := range []string{"{not-json", "", "null", "[]"} {
		if err := os.WriteFile(badJSONPath, []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := ReadInstance(badJSONPath)
		assertExitCode(t, err, ExitRuntime)
		_, err = ReadSnapshotMeta(badJSONPath)
		assertExitCode(t, err, ExitRuntime)
	}

	// Empty secret file -> ExitRuntime (1).
	emptySecretPath := filepath.Join(dir, "empty.token")
	if err := os.WriteFile(emptySecretPath, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = ReadControlToken(emptySecretPath)
	assertExitCode(t, err, ExitRuntime)

	// Fatal persistence failure (missing parent directory) -> ExitStateIO (6).
	unwritable := filepath.Join(dir, "nonexistent-parent", "instance.json")
	assertExitCode(t, WriteInstance(unwritable, instWant), ExitStateIO)
	assertExitCode(t, WriteSnapshotMeta(unwritable, snapWant), ExitStateIO)
	assertExitCode(t, WriteCredentials(unwritable, credsWant), ExitStateIO)
	assertExitCode(t, WriteControlToken(unwritable, tokenWant), ExitStateIO)
	assertExitCode(t, WriteOwnerID(unwritable, ""), ExitStateIO)
}

func TestCheckProjectDirCollision(t *testing.T) {
	root := t.TempDir()
	dirA := filepath.Join(root, "proj-a")
	dirB := filepath.Join(root, "proj-b")
	if err := os.MkdirAll(dirA, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dirB, 0o700); err != nil {
		t.Fatal(err)
	}

	existing := Instance{Name: "app", ProjectDir: dirA}

	// Exact same directory passes.
	if err := CheckProjectDirCollision(existing, dirA); err != nil {
		t.Fatalf("same dir should not collide: %v", err)
	}
	// Non-clean relative form pointing to same directory passes.
	if err := CheckProjectDirCollision(existing, filepath.Join(dirA, ".", "sub", "..")); err != nil {
		t.Fatalf("equivalent uncleaned dir should not collide: %v", err)
	}
	// On Windows, case differences in drive/path represent the same directory.
	if runtime.GOOS == "windows" {
		if err := CheckProjectDirCollision(existing, strings.ToUpper(dirA)); err != nil {
			t.Fatalf("Windows case-variant same dir should not collide: %v", err)
		}
	}

	// Different directory returns ExitUsage (2) with --name hint.
	err := CheckProjectDirCollision(existing, dirB)
	assertExitCode(t, err, ExitUsage)
	var ee *ExitError
	if !errors.As(err, &ee) || !strings.Contains(ee.Hint, "--name") {
		t.Fatalf("expected --name hint on collision, got %v", err)
	}

	// Empty ProjectDir on existing instance fails closed with ExitUsage.
	assertExitCode(t, CheckProjectDirCollision(Instance{Name: "app"}, dirA), ExitUsage)
}

func TestPruneDanglingNames(t *testing.T) {
	root := t.TempDir()
	layout := Layout{
		CacheDir:   filepath.Join(root, "cache"),
		StateDir:   filepath.Join(root, "s"),
		RuntimeDir: filepath.Join(root, "rt"),
	}

	// No names.json yet -> returns empty, no error.
	pruned, err := PruneDanglingNames(layout)
	if err != nil || len(pruned) != 0 {
		t.Fatalf("PruneDanglingNames on empty layout = (%v, %v), want (nil, nil)", pruned, err)
	}

	// Create valid instance "alive" and dangling entries "ghost-b", "ghost-a".
	aliveID := "aaaa2222"
	ghostAID := "bbbb3333"
	ghostBID := "cccc4444"

	if err := os.MkdirAll(layout.InstanceDir(aliveID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteInstance(layout.InstanceJSONPath(aliveID), Instance{
		ID:   aliveID,
		Name: "alive",
	}); err != nil {
		t.Fatal(err)
	}
	// Create directory for ghostB without instance.json to simulate interrupted creation.
	if err := os.MkdirAll(layout.InstanceDir(ghostBID), 0o700); err != nil {
		t.Fatal(err)
	}

	// Place a real instance.json at the parent traversal target to verify
	// malformed/traversal IDs are pruned without touching paths outside i/<id>.
	if err := os.MkdirAll(filepath.Join(layout.StateDir, "escape"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layout.StateDir, "escape", "instance.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := WriteNamesRegistry(layout.NamesPath(), NamesRegistry{
		Names: map[string]string{
			"alive":     aliveID,
			"ghost-b":   ghostBID,
			"ghost-a":   ghostAID,
			"traversal": "../escape",
			"bad-slash": "ab/cd123",
			"bad-upper": "AAAA2222",
			"bad-short": "abc",
		},
	}); err != nil {
		t.Fatal(err)
	}

	pruned, err = PruneDanglingNames(layout)
	if err != nil {
		t.Fatalf("PruneDanglingNames failed: %v", err)
	}
	wantPruned := []string{"bad-short", "bad-slash", "bad-upper", "ghost-a", "ghost-b", "traversal"}
	if !slices.Equal(pruned, wantPruned) {
		t.Fatalf("pruned = %v, want %v", pruned, wantPruned)
	}

	// Verify names.json now retains only "alive".
	reg, err := ReadNamesRegistry(layout.NamesPath())
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.Names) != 1 || reg.Names["alive"] != aliveID {
		t.Fatalf("remaining names = %+v, want only alive->%s", reg.Names, aliveID)
	}

	// Running again is a no-op.
	pruned, err = PruneDanglingNames(layout)
	if err != nil || len(pruned) != 0 {
		t.Fatalf("second PruneDanglingNames = (%v, %v), want empty", pruned, err)
	}
}
