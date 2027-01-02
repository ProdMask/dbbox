package dbbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
	"github.com/ProdMask/dbbox/internal/sandbox/manager"
	"github.com/ProdMask/dbbox/internal/standin"
)

func newTestManager(t *testing.T, opts Options) *Manager {
	t.Helper()
	root := t.TempDir()
	opts.StateDir, opts.CacheDir, opts.RuntimeDir = filepath.Join(root, "s"), filepath.Join(root, "c"), filepath.Join(root, "r")
	opts.Offline = true
	m, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func wantReason(t *testing.T, what string, err error, want Reason) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Errorf("%s: got %v, want an *Error with reason %s", what, err, want)
	} else if e.Reason != want || e.Message == "" || e.ExitCode == 0 {
		t.Errorf("%s: got %+v, want reason %s", what, e, want)
	}
}

// allCalls does everything that a Manager can do with a sandbox of that name.
func allCalls(ctx context.Context, m *Manager, name string) map[string]error {
	calls := map[string]error{}
	_, calls["Up"] = m.Up(ctx, UpOptions{Name: name})
	calls["Down"] = m.Down(ctx, name, DownOptions{})
	_, calls["Inspect"] = m.Inspect(ctx, name)
	_, calls["DSN"] = m.DSN(ctx, name, DSNOptions{})
	_, calls["Env"] = m.Env(ctx, name, EnvOptions{})
	calls["Remove"] = m.Remove(ctx, name, RemoveOptions{})
	_, calls["SnapSave"] = m.SnapSave(ctx, name, "clean", SnapSaveOptions{})
	calls["SnapRestore"] = m.SnapRestore(ctx, name, "clean")
	_, calls["SnapList"] = m.SnapList(ctx, name)
	calls["SnapRemove"] = m.SnapRemove(ctx, name, "clean")
	return calls
}

func allOtherCalls(ctx context.Context, m *Manager) map[string]error {
	calls := map[string]error{}
	calls["Run"] = m.Run(ctx, UpOptions{}, func(UpResult, []string) error { return nil })
	_, calls["List"] = m.List(ctx)
	_, calls["EngineInstall"] = m.EngineInstall(ctx, "mysql@8.4")
	_, calls["EngineList"] = m.EngineList(ctx)
	calls["EngineRemove"] = m.EngineRemove(ctx, "mysql@8.4", EngineRemoveOptions{})
	_, calls["Prune"] = m.Prune(ctx, PruneOptions{})
	return calls
}

func TestNameIsRequired(t *testing.T) {
	m := newTestManager(t, Options{})
	for call, err := range allCalls(context.Background(), m, "") {
		wantReason(t, call, err, ReasonInvalidArgument)
	}
	for call, err := range allCalls(context.Background(), m, "nobody") {
		if call == "Up" {
			wantReason(t, call, err, ReasonOffline)
		} else {
			wantReason(t, call, err, ReasonNotFound)
		}
	}
}

func TestManagerThatWasNotMadeWithNew(t *testing.T) {
	for _, m := range []*Manager{nil, {}} {
		for call, err := range allCalls(context.Background(), m, "shop") {
			wantReason(t, call, err, ReasonInvalidArgument)
		}
		for call, err := range allOtherCalls(context.Background(), m) {
			wantReason(t, call, err, ReasonInvalidArgument)
		}
	}
}

func TestCancelledContext(t *testing.T) {
	m := newTestManager(t, Options{})
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, cancel := context.WithTimeout(context.Background(), -time.Second)
	defer cancel()
	for ctx, cause := range map[context.Context]error{cancelled: context.Canceled, expired: context.DeadlineExceeded} {
		for _, calls := range []map[string]error{allCalls(ctx, m, "shop"), allOtherCalls(ctx, m)} {
			for call, err := range calls {
				wantReason(t, call, err, ReasonCanceled)
				if !errors.Is(err, cause) {
					t.Errorf("%s: %v is not %v", call, err, cause)
				}
			}
		}
	}
}

func TestInvalidOptions(t *testing.T) {
	m := newTestManager(t, Options{})
	ctx := context.Background()
	for _, opts := range []UpOptions{
		{Engine: "postgres@17"}, {Port: 80}, {BufferPool: "much"}, {Timezone: "Athens"}, {Database: "a b"},
		{BootTimeout: -time.Second}, {Gate: GateOptions{EvidencePath: "e.json"}},
	} {
		opts.Name = "shop"
		_, err := m.Up(ctx, opts)
		wantReason(t, fmt.Sprintf("Up %+v", opts), err, ReasonInvalidArgument)
	}
	for _, opts := range []UpOptions{{Name: "shop"}, {TTL: time.Hour}, {IdleTTL: time.Hour}, {Recreate: true}, {Force: true}} {
		err := m.Run(ctx, opts, func(UpResult, []string) error { return nil })
		wantReason(t, fmt.Sprintf("Run %+v", opts), err, ReasonInvalidArgument)
	}
	wantReason(t, "Run without a function", m.Run(ctx, UpOptions{}, nil), ReasonInvalidArgument)
	_, err := m.DSN(ctx, "shop", DSNOptions{Role: "boss"})
	wantReason(t, "DSN", err, ReasonInvalidArgument)
	for _, format := range []Format{"env", "shell", "json", "odbc"} { // the first three are for the command
		_, err := m.DSN(ctx, "shop", DSNOptions{Format: format})
		wantReason(t, "DSN with the format "+string(format), err, ReasonInvalidArgument)
	}
	_, err = m.Prune(ctx, PruneOptions{OlderThan: -1})
	wantReason(t, "Prune", err, ReasonInvalidArgument)
}

// Without options Up must do what "dbbox up <name>" does.
func TestUpOptionsZeroValue(t *testing.T) {
	t.Setenv("DBBOX_ENGINE", "")
	t.Setenv("DBBOX_ENGINE_DIR", "")
	if got, want := (UpOptions{}).internal(), (manager.UpOptions{}); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if got := (UpOptions{TTL: 90 * time.Minute}).internal().TTL; got != "1h30m0s" {
		t.Fatal(got)
	}
}

func TestOptionsWinOverVariables(t *testing.T) {
	root := t.TempDir()
	t.Setenv("DBBOX_HOME", filepath.Join(root, "home"))
	t.Setenv("DBBOX_CACHE", filepath.Join(root, "variable cache"))
	t.Setenv("DBBOX_MIRROR_URL", "https://variable.example")
	t.Setenv("DBBOX_ENGINE", "mariadb@11.8")

	m, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if l := m.m.Layout; l.StateDir != filepath.Join(root, "home", "s") || l.CacheDir != filepath.Join(root, "variable cache") {
		t.Errorf("variables: %+v", l)
	}
	if got := (UpOptions{}).internal(); got.Engine != "" || got.DefaultEngine != "mariadb@11.8" {
		t.Errorf("DBBOX_ENGINE: %+v", got)
	}

	m, err = New(Options{
		StateDir: filepath.Join(root, "state"), CacheDir: filepath.Join(root, "cache"), RuntimeDir: filepath.Join(root, "run"),
		MirrorURL: "https://option.example", Offline: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if l := m.m.Layout; l.StateDir != filepath.Join(root, "state") || l.CacheDir != filepath.Join(root, "cache") || l.RuntimeDir != filepath.Join(root, "run") {
		t.Errorf("options: %+v", l)
	}
	em := m.m.EngineManager.(*engine.Manager)
	if !em.Offline || engine.ResolveMirrorURL(em.MirrorURL) != "https://option.example" {
		t.Errorf("options: offline=%t, mirror=%q", em.Offline, em.MirrorURL)
	}
}

func TestReasonsAreTheSameInside(t *testing.T) {
	for public, internal := range map[Reason]sandbox.Reason{
		ReasonNotFound: sandbox.ReasonNotFound, ReasonNotRunning: sandbox.ReasonNotRunning, ReasonRunning: sandbox.ReasonRunning,
		ReasonExists: sandbox.ReasonExists, ReasonBusy: sandbox.ReasonBusy, ReasonOffline: sandbox.ReasonOffline,
		ReasonPortInUse: sandbox.ReasonPortInUse, ReasonMissingLibrary: sandbox.ReasonMissingLibrary,
		ReasonEngineNotFound: sandbox.ReasonEngineNotFound, ReasonLoadFailed: sandbox.ReasonLoadFailed, ReasonNotLoaded: sandbox.ReasonNotLoaded,
		ReasonCanceled: sandbox.ReasonCanceled,
	} {
		if string(public) != string(internal) {
			t.Errorf("%q is %q inside", public, internal)
		}
	}
}

func TestPruneActionsAreTheSameInside(t *testing.T) {
	for public, internal := range map[PruneAction]manager.PruneAction{
		PruneRemove: manager.PruneRemove, PruneRepair: manager.PruneRepair, PruneStop: manager.PruneStop,
		PruneKeep: manager.PruneKeep, PruneFailed: manager.PruneFailed,
	} {
		if string(public) != string(internal) {
			t.Errorf("%q is %q inside", public, internal)
		}
	}
}

func TestErrorKeepsHintApart(t *testing.T) {
	cause := errors.New("disk full")
	err := publicError(context.Background(), sandbox.NewExitErrorWithHint(sandbox.ExitStateIO, "save the state", "free some space", cause))
	var e *Error
	if !errors.As(err, &e) || e.Message != "save the state: disk full" || e.Hint != "free some space" || e.ExitCode != 6 || e.Reason != "" {
		t.Fatalf("got %+v", e)
	}
	if err.Error() != "save the state: disk full (hint: free some space)" || !errors.Is(err, cause) {
		t.Fatal(err)
	}
}

// Fills every field of the internal type and looks for fields of the public one
// that stay empty or have another name as JSON.
func TestPublicTypesAreFilled(t *testing.T) {
	var s manager.Sandbox
	fill(t, reflect.ValueOf(&s).Elem())
	compareFields(t, reflect.ValueOf(publicSandbox(s)), reflect.ValueOf(s))
	var snap manager.Snapshot
	fill(t, reflect.ValueOf(&snap).Elem())
	compareFields(t, reflect.ValueOf(publicSnapshot(snap)), reflect.ValueOf(snap))
}

func fill(t *testing.T, v reflect.Value) {
	for i := range v.NumField() {
		switch f := v.Field(i); f.Interface().(type) {
		case int, int64:
			f.SetInt(int64(i + 1))
		case bool:
			f.SetBool(true)
		case time.Time:
			f.Set(reflect.ValueOf(time.Unix(int64(i+1), 0)))
		default:
			if f.Kind() != reflect.String {
				t.Fatalf("can't fill %s", v.Type().Field(i).Name)
			}
			f.SetString(v.Type().Field(i).Name)
		}
	}
}

func compareFields(t *testing.T, public, internal reflect.Value) {
	t.Helper()
	tag := func(f reflect.StructField) string {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		return name
	}
	for i := range public.NumField() {
		field := public.Type().Field(i)
		inside, ok := internal.Type().FieldByName(field.Name)
		if !ok || tag(field) != tag(inside) {
			t.Errorf("%s %s: json %q, inside %q", public.Type(), field.Name, tag(field), tag(inside))
			continue
		}
		if got, want := fmt.Sprint(public.Field(i)), fmt.Sprint(internal.FieldByIndex(inside.Index)); got != want {
			t.Errorf("%s %s = %s, want %s", public.Type(), field.Name, got, want)
		}
	}
}

func TestResultsAsJSON(t *testing.T) {
	up, err := json.Marshal(publicUpResult(manager.UpResult{Action: manager.UpCreated}))
	if err != nil || !strings.Contains(string(up), `"action":"created","warnings":[]`) {
		t.Errorf("UpResult: %s, %v", up, err)
	}
	item, err := json.Marshal(PruneItem{Action: PruneRemove, Name: "shop", Path: "x", Reason: "old", Age: time.Hour, Bytes: 7})
	if err != nil || string(item) != `{"action":"remove","name":"shop","path":"x","reason":"old","bytes":7}` {
		t.Errorf("PruneItem: %s, %v", item, err)
	}
}

func TestVersion(t *testing.T) {
	const path = "github.com/ProdMask/dbbox"
	for want, info := range map[string]*debug.BuildInfo{
		"v0.1.0":        {Main: debug.Module{Path: "example.org/app", Version: "v7.0.0"}, Deps: []*debug.Module{{Path: path, Version: "v0.1.0"}}},
		"v0.2.0":        {Main: debug.Module{Path: path, Version: "v0.2.0"}},
		sandbox.Version: {Main: debug.Module{Path: path, Version: "(devel)"}},
	} {
		if got := moduleVersion(info); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if moduleVersion(nil) != sandbox.Version || Version() == "" {
		t.Error("no version without build information")
	}
}

func TestMain(m *testing.M) {
	engine.SearchInstalled = false
	RunIfSupervisor()
	standin.Main()
	// No test may download anything or find the settings or servers of this computer.
	for _, name := range []string{"DBBOX_HOME", "DBBOX_CACHE", "DBBOX_ENGINE", "DBBOX_ENGINE_DIR", "DBBOX_MIRROR_URL"} {
		_ = os.Unsetenv(name)
	}
	_ = os.Setenv("DBBOX_OFFLINE", "1")
	os.Exit(m.Run())
}
