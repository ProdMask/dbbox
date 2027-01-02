package sandbox

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestLibraryPathEnv(t *testing.T) {
	engine := t.TempDir()
	server := filepath.Join(engine, "bin", "mariadbd")
	t.Setenv("LD_LIBRARY_PATH", "/opt/mine")
	if env := LibraryPathEnv(server); env != nil {
		t.Fatalf("engine without links: got %q", env)
	}
	links := filepath.Join(engine, "lib", "dbbox")
	if err := os.MkdirAll(links, 0o755); err != nil {
		t.Fatal(err)
	}
	var want []string
	if runtime.GOOS == "linux" {
		want = []string{"LD_LIBRARY_PATH=" + links + ":/opt/mine"}
	}
	for _, program := range []string{server, filepath.Join(engine, "scripts", "mariadb-install-db")} {
		if env := LibraryPathEnv(program); !slices.Equal(env, want) {
			t.Errorf("%s: got %q, want %q", program, env, want)
		}
	}
}
