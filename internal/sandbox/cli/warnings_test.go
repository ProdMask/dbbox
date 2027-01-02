package cli

import (
	"bytes"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/manager"
)

// A warning can contain lines of the server log, and a dump can put any text there.
func TestWarningsHaveNoControlCharacters(t *testing.T) {
	var stderr bytes.Buffer
	cfg := Config{
		Stderr:         &stderr,
		ManagerFactory: func(sandbox.Options) (*manager.Manager, error) { return &manager.Manager{}, nil },
	}
	printWarnings(cfg, manager.UpResult{Warnings: []string{"event e\x1b[2J\x07"}})
	mgr, err := newManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mgr.Warn("file \x1b]0;x")
	if want := "warning: event e?[2J?\nwarning: file ?]0;x\n"; stderr.String() != want {
		t.Errorf("got %q, want %q", stderr.String(), want)
	}
}
