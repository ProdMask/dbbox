package dbbox_test

import (
	"runtime"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox"
)

// DBBOX_ENGINE_DIR is a setting of the user. A program that asks for an engine must not
// fail because of it. There is no network, so without the folder there is no server.
func TestEngineFolderOfTheUser(t *testing.T) {
	const variable = "DBBOX_ENGINE_DIR"
	noMariaDB := dbbox.ReasonOffline
	if runtime.GOOS == "darwin" || runtime.GOARCH == "arm64" {
		noMariaDB = dbbox.ReasonEngineNotFound // there is none to download for these
	}
	f, ctx := newFixture(t), timeout(t)
	t.Setenv(variable, f.engine) // mariadb 11.8.10
	said := func() string {
		defer func() { f.log.mu.Lock(); f.log.b.Reset(); f.log.mu.Unlock() }()
		return f.log.String()
	}

	fits, err := f.Up(ctx, dbbox.UpOptions{Name: "fits", Engine: "mariadb@11.8"})
	must(t, err)
	if log := said(); fits.EngineDir != f.engine || strings.Contains(log, variable) {
		t.Errorf("the folder fits: %+v, %s", fits, log)
	}
	for engine, want := range map[string]dbbox.Reason{"mysql@8.4": dbbox.ReasonOffline, "mariadb@10.11": noMariaDB} {
		_, err = f.Up(ctx, dbbox.UpOptions{Name: "other", Engine: engine})
		wantError(t, engine, err, want)
		if log := said(); !strings.Contains(log, variable) || !strings.Contains(log, "11.8.10") || !strings.Contains(log, engine) || strings.Contains(log, "--engine-dir") {
			t.Errorf("%s: %q", engine, log)
		}
	}

	// Nobody has asked for an engine, so the folder can be what the user wants.
	_, err = f.Up(ctx, dbbox.UpOptions{Name: "other"})
	e := wantError(t, "without an engine", err, dbbox.ReasonEngineNotFound)
	if !strings.Contains(e.Message, variable) || !strings.Contains(e.Hint, "mariadb@11.8") || strings.Contains(e.Error(), "--engine-dir") {
		t.Errorf("without an engine: %v", e)
	}

	t.Setenv(variable, t.TempDir())
	_, err = f.Up(ctx, dbbox.UpOptions{Name: "other", Engine: "mariadb@11.8"})
	wantError(t, "an empty folder", err, noMariaDB)
	if log := said(); !strings.Contains(log, variable) {
		t.Errorf("an empty folder: %q", log)
	}
	must(t, f.Down(ctx, "fits", dbbox.DownOptions{}))
	_, err = f.Up(ctx, dbbox.UpOptions{Name: "fits"})
	must(t, err)
	_, err = f.Up(ctx, f.up("given"))
	must(t, err)
	if log := said(); strings.Contains(log, variable) {
		t.Errorf("a sandbox that exists, and the option EngineDir: %q", log)
	}
}
