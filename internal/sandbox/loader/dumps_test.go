package loader

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The files in testdata/dumps are written the way each tool does it. The .want
// file next to a dump is what the client gets, with the line ends of Windows, too.
// UPDATE_WANT=1 writes them anew.
func TestSanitizeStream_DumpsOfCommonTools(t *testing.T) {
	dumps, err := filepath.Glob(filepath.Join("testdata", "dumps", "*.sql"))
	if err != nil || len(dumps) == 0 {
		t.Fatalf("no dumps found: %v", err)
	}
	read := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	for _, path := range dumps {
		t.Run(filepath.Base(path), func(t *testing.T) {
			opts := DefaultSanitizeOptions("app")
			opts.EngineFamily = "mysql"
			if strings.HasPrefix(filepath.Base(path), "mariadb") {
				opts.EngineFamily = "mariadb"
			}
			in := read(path)
			out, _, err := runSanitize(t, in, opts)
			if err != nil {
				t.Fatal(err)
			}
			if os.Getenv("UPDATE_WANT") != "" {
				if err := os.WriteFile(path+".want", []byte(out), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want := read(path + ".want")
			compareLines(t, out, want)

			out, _, err = runSanitize(t, strings.ReplaceAll(in, "\n", "\r\n"), opts)
			if err != nil {
				t.Fatalf("with CR LF: %v", err)
			}
			compareLines(t, strings.ReplaceAll(out, "\r\n", "\n"), want)
		})
	}
}

func compareLines(t *testing.T, gotText, wantText string) {
	t.Helper()
	got, want := strings.Split(gotText, "\n"), strings.Split(wantText, "\n")
	for i := range max(len(got), len(want)) {
		var g, w string
		if i < len(got) {
			g = got[i]
		}
		if i < len(want) {
			w = want[i]
		}
		if g != w {
			t.Fatalf("line %d:\n got %q\nwant %q", i+1, g, w)
		}
	}
}
