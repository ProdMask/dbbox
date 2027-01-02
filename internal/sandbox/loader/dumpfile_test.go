package loader

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func gz(t *testing.T, text string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = io.WriteString(w, text)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestOpenDump(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, content []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	big := strings.Repeat("INSERT INTO t VALUES (1);\n", 5000)
	for name, tc := range map[string]struct {
		content []byte
		want    string
	}{
		"plain.sql":           {[]byte("SELECT 1;\n"), "SELECT 1;\n"},
		"empty.sql":           {nil, ""},
		"packed.sql.gz":       {gz(t, big), big},
		"packed.sql":          {gz(t, "SELECT 1;\n"), "SELECT 1;\n"},
		"not_packed.sql.gz":   {[]byte("SELECT 1;\n"), "SELECT 1;\n"},
		"two_members.sql.gz":  {append(gz(t, "SELECT 1;\n"), gz(t, "SELECT 2;\n")...), "SELECT 1;\nSELECT 2;\n"},
		"zeros_behind.sql.gz": {append(append(gz(t, big), gz(t, "SELECT 2;\n")...), make([]byte, 9000)...), big + "SELECT 2;\n"},
	} {
		r, err := OpenDump(write(name, tc.content))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got, err := io.ReadAll(r)
		if err != nil || string(got) != tc.want {
			t.Errorf("%s: read %d bytes, want %d (err %v)", name, len(got), len(tc.want), err)
		}
		if err := r.Close(); err != nil {
			t.Errorf("%s: close: %v", name, err)
		}
	}

	utf16 := []byte("\xff\xfeS\x00E\x00L\x00E\x00C\x00T\x00")
	for name, tc := range map[string]struct {
		content []byte
		want    string
	}{
		"utf16le.sql":    {utf16, "--result-file"},
		"utf16be.sql":    {[]byte("\xfe\xff\x00S\x00E"), "--result-file"},
		"utf16.sql.gz":   {gz(t, string(utf16)), "--result-file"},
		"zip.sql":        {[]byte("PK\x03\x04rest"), "zip"},
		"bzip2.sql":      {[]byte("BZh91AY&SY"), "bzip2"},
		"xz.sql":         {[]byte("\xfd7zXZ\x00rest"), "xz"},
		"zstandard.dump": {[]byte("\x28\xb5\x2f\xfdrest"), "zstd"},
	} {
		p := write(name, tc.content)
		_, err := OpenDump(p)
		if sandbox.ExitCode(err) != sandbox.ExitUsage || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want exit 2 and %q, got %v", name, tc.want, err)
		}
		// The same answer comes before a sandbox is created.
		if _, err := New(nil).Inspect(context.Background(), p, sandbox.GateOptions{}); sandbox.ExitCode(err) != sandbox.ExitUsage {
			t.Errorf("%s: Inspect: want exit 2, got %v", name, err)
		}
	}

	cut := gz(t, big)
	r, err := OpenDump(write("cut.sql.gz", cut[:len(cut)/2]))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := io.ReadAll(r); err == nil {
		t.Error("a cut gzip file must give an error")
	}
}
