package manager

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// Logging out deletes /run/user/<uid>, and macOS cleans up $TMPDIR. The server runs
// on and still answers on its port.
func TestCommandsWithoutTheSocketFile(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)
	t.Setenv(fakeClientHelperEnv, "ok")
	rec := &recordingLoader{DumpLoader: h.mgr.Loader}
	h.mgr.Loader = rec
	socket := filepath.Join(h.rootDir, "shop.sock")
	h.sup.socket = socket
	for _, there := range []bool{true, false} {
		if there {
			if err := os.WriteFile(socket, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Remove(socket); err != nil {
			t.Fatal(err)
		}
		want := ""
		if there {
			want = socket
		}

		res, err := h.mgr.Up(ctx, UpOptions{Name: "shop", FromDump: writeDump(t, h), Recreate: true})
		if err != nil {
			t.Fatal(err)
		}
		if got := rec.requests[len(rec.requests)-1].Socket; got != want {
			t.Errorf("file there: %t: the dump is loaded through %q, want %q", there, got, want)
		}

		spec, err := h.mgr.SQLClientCommand(ctx, "shop", sandbox.RoleRO)
		if err != nil {
			t.Fatal(err)
		}
		options, err := os.ReadFile(spec.DefaultsFile)
		if err != nil {
			t.Fatal(err)
		}
		spec.Cleanup()
		if viaSocket := slices.Contains(spec.Args, "--socket="+socket); viaSocket != there || slices.Contains(spec.Args, "--protocol=TCP") == there {
			t.Errorf("file there: %t: sql gets %q", there, spec.Args)
		}
		if strings.Contains(string(options), "socket=") != there || strings.Contains(string(options), "port=") == there {
			t.Errorf("file there: %t: option file %q", there, options)
		}

		id, cleanup := registerFakeSQLDriver(&fakeSQLServer{threads: "1", questions: "2"})
		var opened []string
		hooks := &EngineDaemonHooks{OpenSQLFn: func(_, dsn string) (*sql.DB, error) {
			opened = append(opened, dsn)
			return sql.Open(fakeSQLDrvName, id)
		}}
		if _, _, err := hooks.QueryIdleStatus(ctx, res.Instance, 23100, socket, sandbox.Credentials{}); err != nil {
			t.Error(err)
		}
		if err := hooks.QuiesceAndShutdown(ctx, res.Instance, 23100, socket, sandbox.Credentials{}, true); err != nil {
			t.Error(err)
		}
		if len(opened) != 2 || strings.Contains(opened[0], "@unix(") != there || strings.Contains(opened[1], "@unix(") != there {
			t.Errorf("file there: %t: opened %q", there, opened)
		}
		cleanup()
	}
}
