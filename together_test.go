package dbbox_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProdMask/dbbox"
	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/standin"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

// ownPort gives a stopped sandbox a port that only this test uses, as if it had got
// it by itself. All packages take their ports from the same range at the same time.
func ownPort(t *testing.T, stopped dbbox.Sandbox) int {
	t.Helper()
	path := filepath.Join(filepath.Dir(stopped.DataDir), "instance.json")
	inst, err := sandbox.ReadInstance(path)
	must(t, err)
	inst.LastPort = freePort(t)
	must(t, sandbox.WriteInstance(path, inst))
	return inst.LastPort
}

// The packages of "go test ./..." run at the same time, each with its own Up.
func TestUpFromSeveralCallersAfterDown(t *testing.T) {
	f, ctx := newFixture(t), timeout(t)
	for _, opts := range []dbbox.UpOptions{f.up("automatic"), {Name: "fixed", Engine: "mariadb@11.8", EngineDir: f.engine, Port: freePort(t)}} {
		first, err := f.Up(ctx, opts)
		must(t, err)
		must(t, f.Down(ctx, opts.Name, dbbox.DownOptions{}))
		port := first.Port
		if opts.Port == 0 {
			port = ownPort(t, first.Sandbox)
		}
		for range 3 {
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() {
					if res, err := f.Up(ctx, dbbox.UpOptions{Name: opts.Name}); err != nil || res.Port != port || len(res.Warnings) > 0 {
						t.Errorf("%s: port %d, warnings %q, %v, want port %d", opts.Name, res.Port, res.Warnings, err, port)
					}
				})
			}
			wg.Wait()
			must(t, f.Down(ctx, opts.Name, dbbox.DownOptions{}))
		}
	}
}

// A snapshot command stops the server and starts it again. Meanwhile others want it.
func TestUpWhileASnapshotIsSaved(t *testing.T) {
	f, ctx := newFixture(t), timeout(t)
	opts := f.up("shop")
	opts.Port = freePort(t)
	_, err := f.Up(ctx, opts)
	must(t, err)
	for round := range 3 {
		var wg sync.WaitGroup
		wg.Go(func() {
			if _, err := f.SnapSave(ctx, "shop", fmt.Sprintf("s%d", round), dbbox.SnapSaveOptions{}); err != nil {
				t.Errorf("SnapSave: %v", err)
			}
		})
		for range 2 {
			wg.Go(func() {
				for range 4 {
					if res, err := f.Up(ctx, dbbox.UpOptions{Name: "shop"}); err != nil || res.Port != opts.Port {
						t.Errorf("Up: port %d, %v", res.Port, err)
					}
				}
			})
		}
		wg.Wait()
	}
}

// Only one of them can have what it wants. The other is told.
func TestUpWithAndWithoutAPort(t *testing.T) {
	f, ctx := newFixture(t), timeout(t)
	_, err := f.Up(ctx, f.up("shop"))
	must(t, err)
	for range 4 {
		must(t, f.Down(ctx, "shop", dbbox.DownOptions{}))
		port := freePort(t)
		var wg sync.WaitGroup
		results, errs := make([]dbbox.UpResult, 3), make([]error, 3)
		for i := range results {
			wg.Go(func() {
				opts := dbbox.UpOptions{Name: "shop"}
				if i == 0 {
					opts.Port = port
				}
				results[i], errs[i] = f.Up(ctx, opts)
			})
		}
		wg.Wait()
		for i, res := range results {
			told := strings.Contains(strings.Join(res.Warnings, "\n"), "--port")
			if errs[i] != nil || res.Port != results[0].Port || told != (i == 0 && res.Port != port) {
				t.Errorf("caller %d: port %d, warnings %q, %v; wanted port %d", i, res.Port, res.Warnings, errs[i], port)
			}
		}
	}
}

// upProcessEnv makes TestUpProcess call Up in a process of its own.
const upProcessEnv = "DBBOX_TEST_UP"

type upProcess struct {
	Root, Engine, Dump string
	HangInGate         bool
	HangInLoad         bool
}

// hang is standard input that doesn't go on.
type hang struct{}

func (hang) Read([]byte) (int, error) {
	fmt.Println("in the load")
	time.Sleep(time.Minute)
	return 0, io.EOF
}

func TestUpProcess(t *testing.T) {
	config := os.Getenv(upProcessEnv)
	if config == "" {
		t.Skip("only for the other tests")
	}
	var p upProcess
	if err := json.Unmarshal([]byte(config), &p); err != nil {
		panic(err)
	}
	box, err := dbbox.New(dbbox.Options{
		StateDir: filepath.Join(p.Root, "s"), CacheDir: filepath.Join(p.Root, "c"), RuntimeDir: filepath.Join(p.Root, "r"), Offline: true,
		LoadGate: func(context.Context, string, dbbox.GateOptions) (dbbox.GateResult, error) {
			if p.HangInGate {
				fmt.Println("in the gate")
				time.Sleep(time.Minute)
			}
			return dbbox.GateResult{}, nil
		},
	})
	if err == nil {
		opts := dbbox.UpOptions{Name: "shop", Engine: "mariadb@11.8", EngineDir: p.Engine, From: p.Dump}
		if p.HangInLoad {
			opts.From, opts.Stdin = "-", io.MultiReader(strings.NewReader("CREATE TABLE t (id int);\n"), hang{})
		}
		var res dbbox.UpResult
		res, err = box.Up(context.Background(), opts)
		if err == nil {
			fmt.Printf("%s %d", res.Action, res.Port)
		}
	}
	var e *dbbox.Error
	if errors.As(err, &e) {
		fmt.Printf("%s: %v", e.Reason, e)
	}
	os.Exit(0)
}

func (f fixture) upProcess(t *testing.T, p upProcess) *exec.Cmd {
	t.Helper()
	p.Root, p.Engine = f.root, f.engine
	config, err := json.Marshal(p)
	must(t, err)
	self, err := os.Executable()
	must(t, err)
	cmd := exec.Command(self, "-test.run=^TestUpProcess$")
	cmd.Env = append(os.Environ(), upProcessEnv+"="+string(config))
	return cmd
}

func TestUpFromSeveralProcesses(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct{ dump, want string }{
		{"", "attached,attached,attached,created"},
		{f.dump(t, "CREATE TABLE t (id int);\n"), "created,exists,exists,exists"},
	} {
		answers := make([]string, 4)
		ports := map[string]bool{}
		var wg sync.WaitGroup
		for i := range answers {
			wg.Go(func() {
				out, err := f.upProcess(t, upProcess{Dump: tc.dump}).Output()
				if err != nil {
					t.Error(err)
				}
				answers[i] = string(out)
			})
		}
		wg.Wait()
		t.Logf("%q", answers)
		for i, answer := range answers {
			what, rest, _ := strings.Cut(answer, " ")
			if answers[i] = strings.TrimSuffix(what, ":"); answers[i] != "exists" {
				ports[rest] = true
			}
		}
		slices.Sort(answers)
		if got := strings.Join(answers, ","); got != tc.want || len(ports) != 1 {
			t.Errorf("with dump %q: %s, ports %v, want %s", tc.dump, got, ports, tc.want)
		}
		must(t, f.Remove(timeout(t), "shop", dbbox.RemoveOptions{Force: true}))
	}
}

// The system frees the lock of a process that was killed. Nothing was created yet.
func TestUpAfterTheCreatorWasKilled(t *testing.T) {
	f, ctx := newFixture(t), timeout(t)
	creator := f.upProcess(t, upProcess{Dump: f.dump(t, "CREATE TABLE t (id int);\n"), HangInGate: true})
	out, err := creator.StdoutPipe()
	must(t, err)
	must(t, creator.Start())
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "in the gate\n" {
		t.Fatalf("%q, %v", line, err)
	}
	time.AfterFunc(700*time.Millisecond, func() { _ = creator.Process.Kill() })
	start := time.Now()
	res, err := f.Up(ctx, f.up("shop"))
	must(t, err)
	_ = creator.Wait()
	if res.Action != dbbox.ActionCreated || time.Since(start) < 600*time.Millisecond {
		t.Errorf("%s after %s", res.Action, time.Since(start))
	}
}

// The program was killed while it loaded the dump. A part of the data is there.
func TestUpAfterAnInterruptedLoad(t *testing.T) {
	f, ctx := newFixture(t), timeout(t)
	creator := f.upProcess(t, upProcess{HangInLoad: true})
	out, err := creator.StdoutPipe()
	must(t, err)
	must(t, creator.Start())
	line, err := bufio.NewReader(out).ReadString('\n')
	_ = creator.Process.Kill()
	_ = creator.Wait()
	if err != nil || line != "in the load\n" {
		t.Fatalf("%q, %v", line, err)
	}

	s, err := f.Inspect(ctx, "shop")
	must(t, err)
	list, err := f.List(ctx)
	must(t, err)
	if s.LoadState != dbbox.LoadStateLoading || len(list) != 1 || list[0].LoadState != dbbox.LoadStateLoading {
		t.Errorf("Inspect: %+v, List: %+v", s, list)
	}
	_, err = f.SnapSave(ctx, "shop", "half", dbbox.SnapSaveOptions{})
	wantError(t, "SnapSave", err, dbbox.ReasonNotLoaded)
	_, err = f.Up(ctx, dbbox.UpOptions{Name: "shop"})
	wantError(t, "Up", err, dbbox.ReasonNotLoaded)
	opts := f.up("shop")
	opts.From = f.dump(t, "CREATE TABLE t (id int);\n")
	_, err = f.Up(ctx, opts)
	wantError(t, "Up with the dump", err, dbbox.ReasonNotLoaded)
	opts.Recreate = true
	res, err := f.Up(ctx, opts)
	must(t, err)
	if res.Action != dbbox.ActionRecreated || res.LoadState != "" || res.Provenance != "checked by the test" {
		t.Errorf("Up with Recreate: %+v", res)
	}
}

func TestLoadGateThatStartsTheSameSandbox(t *testing.T) {
	root, engine, ctx := t.TempDir(), standin.Engine(t), timeout(t)
	var box *dbbox.Manager
	var inside error
	box, err := dbbox.New(dbbox.Options{
		StateDir: filepath.Join(root, "s"), CacheDir: filepath.Join(root, "c"), RuntimeDir: filepath.Join(root, "r"), Offline: true,
		LoadGate: func(ctx context.Context, _ string, _ dbbox.GateOptions) (dbbox.GateResult, error) {
			_, inside = box.Up(ctx, dbbox.UpOptions{Name: "shop"})
			return dbbox.GateResult{}, inside
		},
	})
	must(t, err)
	dump := filepath.Join(root, "dump.sql")
	must(t, os.WriteFile(dump, []byte("SELECT 1;\n"), 0o600))
	_, err = box.Up(ctx, dbbox.UpOptions{Name: "shop", Engine: "mariadb@11.8", EngineDir: engine, From: dump})
	wantError(t, "Up inside", inside, dbbox.ReasonBusy)
	if !errors.Is(err, inside) {
		t.Errorf("Up = %v", err)
	}
	if list, err := box.List(ctx); err != nil || len(list) != 0 {
		t.Errorf("List: %+v, %v", list, err)
	}
}
