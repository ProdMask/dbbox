package manager

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox/loader"
	"github.com/ProdMask/dbbox/internal/standin"
)

type recordingLoader struct {
	DumpLoader
	requests []loader.ClientLoadRequest
}

func (l *recordingLoader) Load(ctx context.Context, req loader.ClientLoadRequest) (loader.ClientLoadResult, error) {
	l.requests = append(l.requests, req)
	return l.DumpLoader.Load(ctx, req)
}

func TestUp_LoadWarningsAndSQLMode(t *testing.T) {
	t.Setenv(fakeClientHelperEnv, "ok")
	h := newTestHarness(t, nil)
	rec := &recordingLoader{DumpLoader: h.mgr.Loader}
	h.mgr.Loader = rec
	for _, tc := range []struct{ name, dump, warning string }{
		{"empty", "", "no SQL statement"},
		{"good", "CREATE TABLE t (i int);\n", ""},
	} {
		opts := UpOptions{Name: tc.name, FromDump: "-", SQLMode: "ANSI_QUOTES", Stdin: strings.NewReader(tc.dump)}
		res, err := h.mgr.Up(context.Background(), opts)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := strings.Join(standin.Warnings(res.Warnings), "\n"); tc.warning == "" && got != "" || !strings.Contains(got, tc.warning) {
			t.Errorf("%s: warnings %q, want %q", tc.name, got, tc.warning)
		}
	}
	for _, req := range rec.requests {
		if req.SanitizeOptions.SQLMode != "ANSI_QUOTES" {
			t.Errorf("the loader got sql_mode %q", req.SanitizeOptions.SQLMode)
		}
		if !req.SanitizeOptions.StripDefiner {
			t.Error("a DEFINER stays in the dump, and the account that loads it may not set one")
		}
	}
}

func TestUp_SaysWhatItLoads(t *testing.T) {
	t.Setenv(fakeClientHelperEnv, "ok")
	h := newTestHarness(t, nil)
	file := filepath.Join(h.rootDir, "shop.sql")
	if err := os.WriteFile(file, []byte(strings.Repeat("SELECT 1;\n", 300)), 0o600); err != nil {
		t.Fatal(err)
	}
	small := filepath.Join(h.rootDir, "small.sql")
	if err := os.WriteFile(small, []byte("SELECT 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ from, want string }{
		"file":           {file, "Loading shop.sql (2.9 KB)\n"},
		"small_file":     {small, "Loading small.sql (10 bytes)\n"},
		"standard_input": {"-", "Loading the dump from standard input\n"},
	} {
		h.progress.Reset()
		opts := UpOptions{Name: name, FromDump: tc.from, Stdin: strings.NewReader("SELECT 1;\n")}
		if _, err := h.mgr.Up(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
		if got := h.progress.String(); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
