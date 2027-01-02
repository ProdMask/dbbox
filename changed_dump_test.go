package dbbox_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/dbbox"
	"github.com/ProdMask/dbbox/internal/standin"
)

// Minutes can pass between the check of a dump and its load: the download of the
// server, the first start. What is loaded must be what the gate has seen.
func TestDumpThatChangesAfterItsCheck(t *testing.T) {
	const text, other = "CREATE TABLE t (id int);\n", "CREATE TABLE u (id int);\n"
	root, engine, ctx := t.TempDir(), standin.Engine(t), timeout(t)
	dump := filepath.Join(root, "dump.sql")
	before := time.Now().Add(-time.Hour).Truncate(time.Second)
	var change func() error
	box, err := dbbox.New(dbbox.Options{
		StateDir: filepath.Join(root, "s"), CacheDir: filepath.Join(root, "c"), RuntimeDir: filepath.Join(root, "r"), Offline: true,
		LoadGate: func(context.Context, string, dbbox.GateOptions) (dbbox.GateResult, error) {
			return dbbox.GateResult{Provenance: "checked"}, change()
		},
	})
	must(t, err)
	t.Cleanup(func() { _ = box.Remove(context.Background(), "shop", dbbox.RemoveOptions{Force: true}) })
	for _, tc := range []struct {
		name   string
		change func() error
		loaded bool
	}{
		{"nothing", func() error { return nil }, true},
		{"written again", func() error { return os.WriteFile(dump, []byte(other), 0o600) }, false},
		{"longer, with the old time", func() error {
			if err := os.WriteFile(dump, []byte(text+other), 0o600); err != nil {
				return err
			}
			return os.Chtimes(dump, before, before)
		}, false},
		{"another file of the same size and time", func() error {
			if err := os.WriteFile(dump+".new", []byte(other), 0o600); err != nil {
				return err
			}
			if err := os.Chtimes(dump+".new", before, before); err != nil {
				return err
			}
			return os.Rename(dump+".new", dump)
		}, false},
	} {
		must(t, os.WriteFile(dump, []byte(text), 0o600))
		must(t, os.Chtimes(dump, before, before))
		change = tc.change
		opts := dbbox.UpOptions{Name: "shop", Engine: "mariadb@11.8", EngineDir: engine, From: dump}
		res, err := box.Up(ctx, opts)
		if tc.loaded {
			must(t, err)
			if res.Provenance != "checked" {
				t.Errorf("%s: %+v", tc.name, res)
			}
			must(t, box.Remove(ctx, "shop", dbbox.RemoveOptions{Force: true}))
			continue
		}
		e := wantError(t, tc.name, err, dbbox.ReasonLoadFailed)
		if e.ExitCode != 3 || !strings.Contains(e.Message, "has changed since it was checked") {
			t.Errorf("%s: %+v", tc.name, e)
		}
		if list, err := box.List(ctx); err != nil || len(list) != 0 {
			t.Errorf("%s: left %+v, %v", tc.name, list, err)
		}
	}
}
