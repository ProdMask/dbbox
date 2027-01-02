package manager

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
)

// templateDriver makes templates whose data tells which one it is.
type templateDriver struct {
	engine.Driver
	made *int
}

func (d templateDriver) InitGoldenTemplate(_ context.Context, _, dataDir string, _ engine.TemplateConfig) error {
	*d.made++
	return os.WriteFile(filepath.Join(dataDir, "ibdata1"), []byte(fmt.Sprint("template ", *d.made)), 0o600)
}

// failingStarts lets the first starts fail like a server that can't read its data.
type failingStarts struct {
	*fakeSupervisor
	fail int
	log  string
	data []string // what each start found in ibdata1
	boot []bool   // and whether the accounts should be there already
}

func (s *failingStarts) start(inst sandbox.Instance) error {
	b, _ := os.ReadFile(filepath.Join(s.layout.DataDir(inst.ID), "ibdata1"))
	s.data = append(s.data, string(b))
	path := s.layout.InstanceJSONPath(inst.ID)
	stored, _ := sandbox.ReadInstance(path)
	s.boot = append(s.boot, stored.Bootstrapped)
	stored.Bootstrapped = true // as the supervisor does before its last steps, which can fail
	_ = sandbox.WriteInstance(path, stored)
	if s.fail == 0 {
		return nil
	}
	s.fail--
	if s.log != "" {
		_ = os.WriteFile(s.layout.ErrorLogPath(inst.ID), []byte(s.log), 0o600)
	}
	return errors.New("server ended with status 1")
}

func (s *failingStarts) StartDetached(ctx context.Context, inst sandbox.Instance, p int) (sandbox.RuntimeState, error) {
	if err := s.start(inst); err != nil {
		return sandbox.RuntimeState{}, err
	}
	return s.fakeSupervisor.StartDetached(ctx, inst, p)
}

func (s *failingStarts) RunEphemeral(ctx context.Context, inst sandbox.Instance, onReady func(sandbox.RuntimeState) error) error {
	if err := s.start(inst); err != nil {
		return err
	}
	return s.fakeSupervisor.RunEphemeral(ctx, inst, onReady)
}

func templateHarness(t *testing.T) (*testHarness, *failingStarts, *int) {
	h := newTestHarness(t, nil)
	made := new(int)
	h.mgr.DriverFor = func(family string) (engine.Driver, error) {
		d, err := engine.DriverFor(family)
		return templateDriver{d, made}, err
	}
	h.mgr.EnsureTemplate = engine.EnsureGoldenTemplate
	sup := &failingStarts{fakeSupervisor: h.sup, log: "[ERROR] InnoDB: the file is damaged\n"}
	h.mgr.Supervisor = sup
	if _, err := h.mgr.Up(context.Background(), UpOptions{Name: "first"}); err != nil {
		t.Fatal(err)
	}
	sup.data, sup.boot = nil, nil
	return h, sup, made
}

func TestFirstStartFailsWithAnOldTemplate(t *testing.T) {
	ctx := context.Background()
	up := func(h *testHarness) error {
		_, err := h.mgr.Up(ctx, UpOptions{Name: "shop"})
		return err
	}
	run := func(h *testHarness) error {
		return h.mgr.RunEphemeral(ctx, RunOptions{}, func(UpResult, []string) error { return nil })
	}
	for name, start := range map[string]func(*testHarness) error{"up": up, "run": run} {
		t.Run(name, func(t *testing.T) {
			h, sup, made := templateHarness(t)
			sup.fail = 1
			if err := start(h); err != nil {
				t.Fatal(err)
			}
			if *made != 2 || fmt.Sprint(sup.data) != "[template 1 template 2]" {
				t.Fatalf("%d templates, starts with %q", *made, sup.data)
			}
			if fmt.Sprint(sup.boot) != "[false false]" {
				t.Errorf("new data counts as bootstrapped: %v", sup.boot)
			}
		})
		t.Run(name+" fails again", func(t *testing.T) {
			h, sup, made := templateHarness(t)
			sup.fail = 9
			if err := start(h); err == nil {
				t.Fatal("no error")
			}
			if *made != 2 || len(sup.data) != 2 {
				t.Fatalf("%d templates, %d starts, want one new try", *made, len(sup.data))
			}
		})
		for why, log := range map[string]string{
			"server never ran": "",
			"port in use":      "[ERROR] Can't start server: Bind on TCP/IP port: Address already in use\n",
		} {
			t.Run(name+" "+why, func(t *testing.T) {
				h, sup, made := templateHarness(t)
				sup.fail, sup.log = 1, log
				if err := start(h); err == nil {
					t.Fatal("no error")
				}
				if *made != 1 || len(sup.data) != 1 {
					t.Fatalf("%d templates, %d starts, want no new try", *made, len(sup.data))
				}
			})
		}
	}
}

func TestRunDoesNotRepeatACommandThatFailed(t *testing.T) {
	h, sup, made := templateHarness(t)
	calls := 0
	err := h.mgr.RunEphemeral(context.Background(), RunOptions{}, func(UpResult, []string) error {
		calls++
		return errors.New("the command failed")
	})
	if err == nil || calls != 1 || *made != 1 || len(sup.data) != 1 {
		t.Fatalf("err=%v calls=%d templates=%d starts=%d", err, calls, *made, len(sup.data))
	}
}
