package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestEnsureGoldenTemplate_DamagedOneIsMadeNew(t *testing.T) {
	layout := testLayout(t)
	spec := sandbox.EngineSpec{Family: "mysql", Version: "8.4.4"}
	cfg := TemplateConfig{LCTN: 1}
	drv := &stubTemplateDriver{onInit: func(dir string) error {
		for name, body := range map[string]string{"ibdata1": "innodb-system", "mysql/user.ibd": "users", "auto.cnf": "x"} {
			p := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				return err
			}
		}
		return nil
	}}
	ensure := func() string {
		t.Helper()
		dir, err := EnsureGoldenTemplate(context.Background(), layout, drv, "/fake/basedir", spec, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return dir
	}
	dir := ensure()

	for what, damage := range map[string]func() error{
		"nothing":     func() error { return nil },
		"empty file":  func() error { return os.Truncate(filepath.Join(dir, "ibdata1"), 0) },
		"lost file":   func() error { return os.Remove(filepath.Join(dir, "ibdata1")) },
		"lost folder": func() error { return os.RemoveAll(filepath.Join(dir, "mysql")) },
		"no file list": func() error {
			return os.WriteFile(filepath.Join(dir, "..", ".made"), []byte(`{"key":"x"}`), 0o600)
		},
	} {
		before := drv.initCalls
		if err := damage(); err != nil {
			t.Fatal(err)
		}
		ensure()
		want := 1
		if what == "nothing" {
			want = 0
		}
		if drv.initCalls-before != want {
			t.Errorf("%s: made %d times, want %d", what, drv.initCalls-before, want)
		}
		if b, err := os.ReadFile(filepath.Join(dir, "ibdata1")); err != nil || string(b) != "innodb-system" {
			t.Errorf("%s: ibdata1 is %q, %v", what, b, err)
		}
	}
}

func TestEnsureGoldenTemplate_OneThatDoesNotStartIsMadeNewOnce(t *testing.T) {
	layout := testLayout(t)
	spec := sandbox.EngineSpec{Family: "mysql", Version: "8.4.4"}
	drv := &stubTemplateDriver{onInit: func(dir string) error {
		return os.WriteFile(filepath.Join(dir, "ibdata1"), []byte("x"), 0o600)
	}}
	ensure := func(cfg TemplateConfig) string {
		t.Helper()
		dir, err := EnsureGoldenTemplate(context.Background(), layout, drv, "/fake/basedir", spec, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return dir
	}
	bad := TemplateMadeAt(ensure(TemplateConfig{}))
	if bad.IsZero() {
		t.Fatal("no creation time")
	}
	// Two commands found the same one bad. The second must keep the new one.
	ensure(TemplateConfig{BadMadeAt: bad})
	dir := ensure(TemplateConfig{BadMadeAt: bad})
	if drv.initCalls != 2 || TemplateMadeAt(dir).Equal(bad) {
		t.Fatalf("made %d times, want 2", drv.initCalls)
	}
}
