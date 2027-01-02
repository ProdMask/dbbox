package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
	"github.com/ProdMask/dbbox/internal/standin"
)

// countEnv names a file. With it this program is one that has nothing but the
// commands in main. It counts itself, because with a fault it would start itself
// for ever.
const countEnv = "DBBOX_TEST_COMMANDS_ONLY"

func TestMain(m *testing.M) {
	engine.SearchInstalled = false
	if count := os.Getenv(countEnv); count != "" && !strings.HasPrefix(filepath.Base(os.Args[0]), "mariadb") {
		f, err := os.OpenFile(count, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			os.Exit(99)
		}
		_, _ = f.WriteString("x")
		_ = f.Close()
		if b, err := os.ReadFile(count); err != nil || len(b) > 4 {
			os.Exit(99)
		}
		os.Exit(Run(context.Background(), os.Args[1:], Config{Command: "myapp"}))
	}
	dbbox.RunIfSupervisor()
	standin.Main()
	for _, name := range []string{"DBBOX_HOME", "DBBOX_CACHE", "DBBOX_ENGINE", "DBBOX_ENGINE_DIR", "DBBOX_MIRROR_URL"} {
		_ = os.Unsetenv(name)
	}
	_ = os.Setenv("DBBOX_OFFLINE", "1") // No test may download anything.
	os.Exit(m.Run())
}

func run(t *testing.T, cfg Config, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	if cfg.Options.StateDir == "" {
		root := t.TempDir()
		cfg.Options.StateDir, cfg.Options.CacheDir, cfg.Options.RuntimeDir = filepath.Join(root, "s"), filepath.Join(root, "c"), filepath.Join(root, "r")
	}
	var out, errOut bytes.Buffer
	cfg.Stdin, cfg.Stdout, cfg.Stderr = strings.NewReader(""), &out, &errOut
	code = Run(context.Background(), args, cfg)
	return code, out.String(), errOut.String()
}

func TestRun(t *testing.T) {
	cfg := Config{Command: "myapp db", Version: "v7"}
	if code, stdout, _ := run(t, cfg, "version"); code != 0 || stdout != "myapp db v7\n" {
		t.Errorf("version: %d %q", code, stdout)
	}
	if code, stdout, _ := run(t, Config{}, "version"); code != 0 || stdout != "dbbox "+dbbox.Version()+"\n" {
		t.Errorf("version without settings: %d %q", code, stdout)
	}
	if code, stdout, stderr := run(t, cfg, "ls", "--json"); code != 0 || !strings.Contains(stdout, `"sandboxes": []`) {
		t.Errorf("ls: %d %q %q", code, stdout, stderr)
	}
	if code, _, stderr := run(t, cfg, "down", "shop"); code != 1 || !strings.HasPrefix(stderr, "myapp db: ") {
		t.Errorf("down: %d %q", code, stderr)
	}
	if code, stdout, _ := run(t, cfg, "help"); code != 0 || strings.Contains(stdout, "update") {
		t.Errorf("help: %d, offers to update the program:\n%s", code, stdout)
	}
}

func TestProgramWithNothingButRun(t *testing.T) {
	root := t.TempDir()
	count := filepath.Join(root, "count")
	program := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = append(os.Environ(), countEnv+"="+count, "DBBOX_HOME="+filepath.Join(root, "home"))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("%q: %v\n%s", args, err, out)
		}
		return string(out)
	}
	if out := program("up", "shop", "--engine", "mariadb@11.8", "--engine-dir", standin.Engine(t)); !strings.Contains(out, "Started sandbox shop") {
		t.Error(out)
	}
	if out := program("down", "shop", "--rm"); !strings.Contains(out, "shop") {
		t.Error(out)
	}
	if b, err := os.ReadFile(count); len(b) != 3 { // up, its supervisor, down
		t.Errorf("%d processes, %v", len(b), err)
	}
}

func TestLoadGateIsAsked(t *testing.T) {
	dump := filepath.Join(t.TempDir(), "x.sql")
	if err := os.WriteFile(dump, []byte("SELECT 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var path string
	var asked dbbox.GateOptions
	cfg := Config{Options: dbbox.Options{LoadGate: func(_ context.Context, p string, o dbbox.GateOptions) (dbbox.GateResult, error) {
		path, asked = p, o
		return dbbox.GateResult{}, errors.New("3 e-mail addresses in it")
	}}}
	code, _, stderr := run(t, cfg, "up", "shop", "--from", dump, "--no-scan", "--evidence", "e.json", "--allow-unmasked")
	if code != 3 || !strings.Contains(stderr, "the dump was refused: 3 e-mail addresses in it") {
		t.Errorf("exit code %d, %s", code, stderr)
	}
	if path != dump || asked != (dbbox.GateOptions{EvidencePath: "e.json", AllowUnmasked: true, NoScan: true}) {
		t.Errorf("asked with %q %+v", path, asked)
	}
}

func TestInternalOptionsHasEveryOption(t *testing.T) {
	opts := dbbox.Options{
		StateDir: "s", CacheDir: "c", RuntimeDir: "r", MirrorURL: "m", Offline: true, Progress: os.Stderr,
		LoadGate: func(context.Context, string, dbbox.GateOptions) (dbbox.GateResult, error) {
			return dbbox.GateResult{Provenance: "masked"}, nil
		},
	}
	in := internalOptions(opts)
	public, internal := reflect.ValueOf(opts), reflect.ValueOf(in)
	for i := range public.NumField() {
		name := public.Type().Field(i).Name
		if public.Field(i).IsZero() {
			t.Errorf("this test does not set %s", name)
		}
		if f := internal.FieldByName(name); !f.IsValid() || f.IsZero() {
			t.Errorf("%s is lost", name)
		}
	}
	if res, err := in.LoadGate(context.Background(), "x.sql", struct {
		EvidencePath          string
		AllowUnmasked, NoScan bool
	}{}); err != nil || res.Provenance != "masked" {
		t.Errorf("got %+v, %v", res, err)
	}
}
