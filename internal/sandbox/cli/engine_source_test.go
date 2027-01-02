package cli_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestUpAndInspect_PrintTheEngineFolder(t *testing.T) {
	h := newCLIHarness(t)
	dir := t.TempDir()
	for _, args := range [][]string{{"up", "--name", "shop", "--engine-dir", dir}, {"inspect", "shop"}} {
		code, stdout, stderr := h.run(context.Background(), args...)
		if code != 0 || !strings.Contains(stdout, "Engine dir:  "+dir+" (given)\n") {
			t.Errorf("%v: exit %d, %s%s", args, code, stdout, stderr)
		}
		code, stdout, stderr = h.run(context.Background(), append(args, "--json")...)
		var out struct {
			Instance struct {
				EngineDir    string `json:"engine_dir"`
				EngineSource string `json:"engine_source"`
			} `json:"sandbox"`
		}
		if err := json.Unmarshal([]byte(stdout), &out); code != 0 || err != nil {
			t.Fatalf("%v --json: exit %d, %v, %s", args, code, err, stderr)
		}
		if out.Instance.EngineDir != dir || out.Instance.EngineSource != "given" {
			t.Errorf("%v --json: %+v", args, out.Instance)
		}
	}
}
