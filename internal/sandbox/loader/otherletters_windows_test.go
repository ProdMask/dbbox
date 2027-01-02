package loader

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// mysql.exe can't open an option file in a folder with other letters than ASCII.
func TestOptionFileInAFolderWithOtherLetters(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Σωτήρης")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := sandbox.PlainPath(dir); err != nil {
		t.Skipf("no short names on this volume: %v", err)
	}
	t.Setenv(helperEnvKey, "1")
	t.Setenv(helperModeKey, "ok")
	for family, keepsPath := range map[string]bool{"mysql": false, "mariadb": true} {
		record := filepath.Join(dir, family+".json")
		t.Setenv(helperOutKey, record)
		_, err := ExecuteClientLoad(context.Background(), ClientLoadRequest{
			ClientBinary: mockBinaryPath(t), EngineFamily: family, Port: 23102, User: "dbbox_rw", Password: "x",
			Database: "app", TmpDir: filepath.Join(dir, "tmp"), DumpPath: "-",
			Stdin: strings.NewReader("SELECT 1;\n"),
		})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(record)
		if err != nil {
			t.Fatal(err)
		}
		var rec mockClientRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		if !rec.DefaultsExists || strings.Contains(rec.DefaultsFile, "Σωτήρης") != keepsPath {
			t.Errorf("%s got the option file %q (readable: %v)", family, rec.DefaultsFile, rec.DefaultsExists)
		}
		assertNoTempCNFLeft(t, filepath.Join(dir, "tmp"))
	}
}
