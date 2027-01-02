package logtail

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "error.log")
	var out bytes.Buffer
	Print(&out, path)
	Print(nil, path)
	if err := os.WriteFile(path, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	Print(&out, path)
	if out.Len() != 0 {
		t.Errorf("no log: %q", out.String())
	}

	if err := os.WriteFile(path, []byte(strings.Repeat("old\r\n", 50000)+"last \x1b[2J\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	Print(&out, path)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != maxLines+1 || lines[maxLines] != "  last ?[2J" || lines[1] != "  old" {
		t.Errorf("%d lines: %q", len(lines), out.String())
	}
}
