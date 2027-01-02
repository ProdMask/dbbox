package dbbox_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/ProdMask/dbbox"
	"github.com/ProdMask/dbbox/internal/standin"
)

// These tests use nothing but the public package. They start the stand-in server.

var errPersonalData = errors.New("there are e-mail addresses in it")

type fixture struct {
	*dbbox.Manager
	root   string
	engine string
	log    *lockedBuffer
}

type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	f := fixture{root: t.TempDir(), engine: standin.Engine(t), log: &lockedBuffer{}}
	box, err := dbbox.New(dbbox.Options{
		StateDir:   filepath.Join(f.root, "s"),
		CacheDir:   filepath.Join(f.root, "c"),
		RuntimeDir: filepath.Join(f.root, "r"),
		Offline:    true,
		Progress:   f.log,
		LoadGate: func(_ context.Context, dump string, _ dbbox.GateOptions) (dbbox.GateResult, error) {
			if dump == "-" {
				return dbbox.GateResult{}, nil
			}
			if b, err := os.ReadFile(dump); err != nil || strings.Contains(string(b), "@") {
				return dbbox.GateResult{}, errors.Join(errPersonalData, err)
			}
			return dbbox.GateResult{Provenance: "checked by the test"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.Manager = box
	t.Cleanup(func() {
		left, _ := box.List(context.Background())
		for _, s := range left {
			_ = box.Remove(context.Background(), s.Name, dbbox.RemoveOptions{Force: true})
		}
		if t.Failed() {
			t.Logf("progress:\n%s", f.log)
		}
	})
	return f
}

func (f fixture) dump(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(f.root, "dump.sql")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (f fixture) up(name string) dbbox.UpOptions {
	return dbbox.UpOptions{Name: name, Engine: "mariadb@11.8", EngineDir: f.engine}
}

// leftBehind lists the data of all sandboxes, also of those without a name.
func (f fixture) leftBehind(t *testing.T) []string {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join(f.root, "s", "i", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return dirs
}

func timeout(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantError(t *testing.T, what string, err error, want dbbox.Reason) *dbbox.Error {
	t.Helper()
	var e *dbbox.Error
	if !errors.As(err, &e) {
		t.Fatalf("%s: got %v, want an *Error with reason %s", what, err, want)
	}
	if e.Reason != want {
		t.Errorf("%s: reason %q, want %q: %v", what, e.Reason, want, err)
	}
	return e
}

func TestLifecycle(t *testing.T) {
	f, ctx := newFixture(t), timeout(t)
	dump := f.dump(t, "CREATE TABLE t (id int);\n")

	opts := f.up("shop")
	opts.From = dump
	first, err := f.Up(ctx, opts)
	must(t, err)
	if first.Action != dbbox.ActionCreated || first.State != dbbox.StateRunning || first.Port == 0 || first.Host != "127.0.0.1" ||
		first.Engine != "mariadb" || first.Version != "11.8.10" || first.Database != "app" || first.Provenance != "checked by the test" {
		t.Errorf("created: %+v", first)
	}
	again, err := f.Up(ctx, dbbox.UpOptions{Name: "shop"})
	must(t, err)
	if again.Action != dbbox.ActionAttached || again.Port != first.Port {
		t.Errorf("second Up: %+v", again)
	}
	_, err = f.Up(ctx, opts)
	wantError(t, "Up with a dump for a sandbox that exists", err, dbbox.ReasonExists)

	for _, opts := range []dbbox.DSNOptions{{HidePassword: true}, {Role: dbbox.RoleRO}} {
		_, err := f.DSN(ctx, "shop", opts)
		must(t, err)
	}
	if s, err := f.Inspect(ctx, "shop"); err != nil || s.Provenance != "checked by the test" {
		t.Errorf("nobody could write, but the provenance is %q, %v", s.Provenance, err)
	}
	dsn, err := f.DSN(ctx, "shop", dbbox.DSNOptions{Format: dbbox.FormatGo})
	must(t, err)
	db, err := sql.Open("mysql", dsn)
	must(t, err)
	if err := db.PingContext(ctx); err != nil {
		t.Errorf("connect with %s: %v", dsn, err)
	}
	_ = db.Close()
	env, err := f.Env(ctx, "shop", dbbox.EnvOptions{Role: dbbox.RoleRO})
	must(t, err)
	uri, err := f.DSN(ctx, "shop", dbbox.DSNOptions{Role: dbbox.RoleRO})
	must(t, err)
	if !slices.Contains(env, "DATABASE_URL="+uri) || !slices.Contains(env, fmt.Sprintf("MYSQL_TCP_PORT=%d", first.Port)) {
		t.Errorf("Env: %q does not match %s", env, uri)
	}
	_, password, _ := strings.Cut(strings.TrimPrefix(uri, "mysql://"), ":")
	password, _, _ = strings.Cut(password, "@")
	if shown, err := f.DSN(ctx, "shop", dbbox.DSNOptions{Role: dbbox.RoleRO, HidePassword: true}); err != nil || password == "" || strings.Contains(shown, password) {
		t.Errorf("DSN with HidePassword: %q, %v", shown, err)
	}

	note := filepath.Join(first.DataDir, "note.txt")
	must(t, os.WriteFile(note, []byte("before"), 0o600))
	saved, err := f.SnapSave(ctx, "shop", "clean", dbbox.SnapSaveOptions{Note: "all fine"})
	must(t, err)
	_, err = f.SnapSave(ctx, "shop", "clean", dbbox.SnapSaveOptions{})
	wantError(t, "SnapSave with a name that is taken", err, dbbox.ReasonExists)
	if list, err := f.SnapList(ctx, "shop"); err != nil || len(list) != 1 || list[0] != saved || saved.Name != "clean" || saved.Note != "all fine" || saved.TotalBytes == 0 {
		t.Errorf("SnapList: %+v, %v; saved %+v", list, err, saved)
	}
	must(t, os.WriteFile(note, []byte("after"), 0o600))
	must(t, f.SnapRestore(ctx, "shop", "clean"))
	if b, err := os.ReadFile(note); string(b) != "before" {
		t.Errorf("after SnapRestore the data is %q, %v", b, err)
	}
	if s, err := f.Inspect(ctx, "shop"); err != nil || s.State != dbbox.StateRunning || s.SnapshotCount != 1 {
		t.Errorf("Inspect: %+v, %v", s, err)
	}
	must(t, f.SnapRemove(ctx, "shop", "clean"))
	wantError(t, "SnapRestore of a removed snapshot", f.SnapRestore(ctx, "shop", "clean"), dbbox.ReasonNotFound)

	wantError(t, "Remove while it runs", f.Remove(ctx, "shop", dbbox.RemoveOptions{}), dbbox.ReasonRunning)
	must(t, f.Down(ctx, "shop", dbbox.DownOptions{}))
	_, err = f.DSN(ctx, "shop", dbbox.DSNOptions{})
	wantError(t, "DSN of a stopped sandbox", err, dbbox.ReasonNotRunning)
	if list, err := f.List(ctx); err != nil || len(list) != 1 || list[0].Name != "shop" || list[0].State != dbbox.StateStopped || list[0].Port != 0 {
		t.Errorf("List: %+v, %v", list, err)
	}
	restarted, err := f.Up(ctx, dbbox.UpOptions{Name: "shop"})
	must(t, err)
	if restarted.Action != dbbox.ActionStarted {
		t.Errorf("Up after Down: %+v", restarted)
	}
	opts.From, opts.Recreate = "", true
	recreated, err := f.Up(ctx, opts)
	must(t, err)
	if recreated.Action != dbbox.ActionRecreated || recreated.Provenance != "empty" {
		t.Errorf("Recreate: %+v", recreated)
	}
	must(t, f.Remove(ctx, "shop", dbbox.RemoveOptions{Force: true}))
	if left := f.leftBehind(t); len(left) > 0 {
		t.Errorf("left behind: %q", left)
	}
}

func TestRun(t *testing.T) {
	f, ctx := newFixture(t), timeout(t)
	own := errors.New("a test failed")
	var dir string
	err := f.Run(ctx, f.up(""), func(db dbbox.UpResult, env []string) error {
		dir = db.DataDir
		if _, err := os.Stat(dir); err != nil || db.Port == 0 || !slices.Contains(env, fmt.Sprintf("MYSQL_TCP_PORT=%d", db.Port)) {
			t.Errorf("%+v, %q, %v", db, env, err)
		}
		if list, err := f.List(ctx); err != nil || len(list) != 0 {
			t.Errorf("List: %+v, %v", list, err)
		}
		return own
	})
	if e := wantError(t, "Run", err, ""); !errors.Is(err, own) || e.Message != own.Error() || e.ExitCode != 1 {
		t.Errorf("got %+v", e)
	}
	if _, err := os.Stat(dir); dir == "" || !os.IsNotExist(err) {
		t.Errorf("%q is still there: %v", dir, err)
	}
}

// Only in the Manager that runs it, and only as long as the function works.
func TestRunGivesASandboxThatCanBeFound(t *testing.T) {
	f, ctx := newFixture(t), timeout(t)
	other, err := dbbox.New(dbbox.Options{StateDir: filepath.Join(f.root, "s"), CacheDir: filepath.Join(f.root, "c"), RuntimeDir: filepath.Join(f.root, "r"), Offline: true})
	must(t, err)
	opts := f.up("")
	opts.From = f.dump(t, "SET GLOBAL max_connections = 5;\nCREATE TABLE t (id int);\n")
	var name string
	must(t, f.Run(ctx, opts, func(db dbbox.UpResult, env []string) error {
		name = db.Name
		if db.Action != dbbox.ActionCreated || !strings.Contains(strings.Join(db.Warnings, "\n"), "SET GLOBAL") || db.Provenance != "checked by the test" {
			t.Errorf("%+v", db)
		}
		// The function has the password of an account that can write.
		if s, err := f.Inspect(ctx, name); err != nil || s.Port != db.Port || s.State != dbbox.StateRunning || s.Provenance != "modified" {
			t.Errorf("Inspect: %+v, %v", s, err)
		}
		dsn, err := f.DSN(ctx, name, dbbox.DSNOptions{Format: dbbox.FormatGo})
		must(t, err)
		conn, err := sql.Open("mysql", dsn)
		must(t, err)
		defer func() { _ = conn.Close() }()
		if err := conn.PingContext(ctx); err != nil {
			t.Errorf("connect with %s: %v", dsn, err)
		}
		same, err := f.Env(ctx, name, dbbox.EnvOptions{})
		must(t, err)
		readOnly, err := f.Env(ctx, name, dbbox.EnvOptions{Role: dbbox.RoleRO})
		must(t, err)
		if !slices.Equal(same, env) || slices.Equal(readOnly, env) {
			t.Errorf("Env = %q, for reading %q, the function got %q", same, readOnly, env)
		}
		_, err = other.Inspect(ctx, name)
		wantError(t, "Inspect in another Manager", err, dbbox.ReasonNotFound)
		wantError(t, "Down", f.Down(ctx, name, dbbox.DownOptions{}), dbbox.ReasonNotFound)
		return nil
	}))
	_, err = f.Inspect(ctx, name)
	wantError(t, "Inspect after Run", err, dbbox.ReasonNotFound)
	if strings.Count(f.log.String(), "warning: left out statements for the server") != 1 {
		t.Errorf("Progress has no warning, or more than one:\n%s", f.log)
	}
}

// The new settings are stored, but the server goes on with the old ones.
func TestUpWarnsAboutSettingsThatWait(t *testing.T) {
	f, ctx := newFixture(t), timeout(t)
	first, err := f.Up(ctx, f.up("shop"))
	must(t, err)
	second, err := f.Up(ctx, dbbox.UpOptions{Name: "shop", Port: standin.FreePort(t), BufferPool: "128M"})
	must(t, err)
	said := strings.Join(second.Warnings, "\n")
	if second.Port != first.Port || !strings.Contains(said, "--port") || !strings.Contains(said, "--buffer-pool 128M") {
		t.Errorf("second Up: port %d, before %d, %q", second.Port, first.Port, second.Warnings)
	}
	for _, w := range second.Warnings {
		if !strings.Contains(f.log.String(), "warning: "+w+"\n") {
			t.Errorf("%q is not in Progress:\n%s", w, f.log)
		}
	}
}

func TestRefusedAndBrokenDumps(t *testing.T) {
	f, ctx := newFixture(t), timeout(t)
	opts := f.up("shop")
	opts.From = f.dump(t, "INSERT INTO t VALUES ('ann@example.org');\n")
	opts.Gate.NoScan = true
	_, err := f.Up(ctx, opts)
	if e := wantError(t, "a dump that the gate refuses", err, dbbox.ReasonLoadFailed); !errors.Is(err, errPersonalData) || e.ExitCode != 3 {
		t.Errorf("got %+v", e)
	}
	opts.From = f.dump(t, "no such command;\n")
	_, err = f.Up(ctx, opts)
	wantError(t, "a dump with an error", err, dbbox.ReasonLoadFailed)
	if left := f.leftBehind(t); len(left) > 0 {
		t.Errorf("left behind: %q", left)
	}

	opts.From, opts.Stdin = "-", strings.NewReader("SELECT 1;\n")
	_, err = f.Up(ctx, opts)
	must(t, err)
}

// The server is not ready yet when the context ends.
func TestCancelWhileStarting(t *testing.T) {
	f := newFixture(t)
	t.Setenv(standin.SlowStartEnv, "1")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(3*time.Second, cancel)
	_, err := f.Up(ctx, f.up("shop"))
	wantError(t, "Up", err, dbbox.ReasonCanceled)

	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err = f.Run(ctx, f.up(""), func(dbbox.UpResult, []string) error { return errors.New("the server can't be ready") })
	wantError(t, "Run", err, dbbox.ReasonCanceled)
	if left := f.leftBehind(t); len(left) > 0 {
		t.Errorf("left behind: %q", left)
	}
}

func TestSeveralGoroutines(t *testing.T) {
	f, ctx := newFixture(t), timeout(t)
	names := []string{"one", "two"}
	var wg sync.WaitGroup
	errs := make([]error, len(names))
	ports := make([]int, 2*len(names))
	for i, name := range names {
		wg.Go(func() {
			res, err := f.Up(ctx, f.up(name))
			ports[2*i] = res.Port
			if err == nil {
				err = f.Run(ctx, f.up(""), func(db dbbox.UpResult, _ []string) error {
					ports[2*i+1] = db.Port
					return nil
				})
			}
			errs[i] = err
		})
	}
	wg.Wait()
	must(t, errors.Join(errs...))
	list, err := f.List(ctx)
	must(t, err)
	if len(list) != 2 || list[0].Name != "one" || list[1].Name != "two" || ports[0] == ports[2] || slices.Contains(ports, 0) {
		t.Errorf("ports %v, %+v", ports, list)
	}
}

func TestPrune(t *testing.T) {
	f, ctx := newFixture(t), timeout(t)
	_, err := f.Up(ctx, f.up("shop"))
	must(t, err)
	must(t, f.Down(ctx, "shop", dbbox.DownOptions{}))
	for _, dryRun := range []bool{true, false} {
		if n := len(f.leftBehind(t)); n != 1 {
			t.Fatalf("%d sandboxes before Prune", n)
		}
		items, err := f.Prune(ctx, dbbox.PruneOptions{OlderThan: time.Nanosecond, DryRun: dryRun})
		must(t, err)
		if len(items) != 1 || items[0].Action != dbbox.PruneRemove || items[0].Name != "shop" || items[0].Bytes == 0 {
			t.Errorf("dry run %t: %+v", dryRun, items)
		}
	}
	if left := f.leftBehind(t); len(left) > 0 {
		t.Errorf("left behind: %q", left)
	}
}

func TestEngines(t *testing.T) {
	f, ctx := newFixture(t), timeout(t)
	_, err := f.EngineInstall(ctx, "mysql@8.4")
	want := dbbox.ReasonOffline
	if runtime.GOOS == "windows" && runtime.GOARCH == "arm64" {
		want = dbbox.ReasonEngineNotFound
	}
	wantError(t, "EngineInstall", err, want)
	if list, err := f.EngineList(ctx); err != nil || len(list) != 0 {
		t.Errorf("EngineList: %+v, %v", list, err)
	}
	wantError(t, "EngineRemove", f.EngineRemove(ctx, "mysql@8.4", dbbox.EngineRemoveOptions{}), dbbox.ReasonEngineNotFound)
}

// The server has got the request and ends, although nobody has waited for its answer.
func TestDownWithALateAnswer(t *testing.T) {
	f, ctx := newFixture(t), timeout(t)
	t.Setenv(standin.LateShutdownEnv, "2s")
	_, err := f.Up(ctx, f.up("shop"))
	must(t, err)
	if err := f.Down(ctx, "shop", dbbox.DownOptions{Timeout: time.Second}); err != nil { // elsewhere a signal ends it
		wantError(t, "Down", err, dbbox.ReasonBusy)
	}
	var s dbbox.Sandbox
	for range 100 {
		if s, err = f.Inspect(ctx, "shop"); err != nil || s.State != dbbox.StateRunning {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil || s.State != dbbox.StateStopped {
		t.Errorf("state %q, %v, want stopped", s.State, err)
	}
	_, err = f.SnapSave(ctx, "shop", "after", dbbox.SnapSaveOptions{})
	must(t, err)
}
