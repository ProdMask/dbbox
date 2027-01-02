package cli_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestUpTakesTheNameWithAndWithoutFlag(t *testing.T) {
	h := newCLIHarness(t)
	if code, out, stderr := h.run(context.Background(), "up", "shop", "--db", "orders"); code != 0 || !strings.Contains(out, "Started sandbox shop") {
		t.Fatalf("up shop: exit %d, %s%s", code, out, stderr)
	}
	if code, out, stderr := h.run(context.Background(), "up", "--name", "shop"); code != 0 || !strings.Contains(out, "Attached to sandbox shop") {
		t.Errorf("up --name shop: exit %d, %s%s", code, out, stderr)
	}
	for _, args := range [][]string{{"up", "shop", "other"}, {"up", "shop", "--name", "other"}, {"up", "shop", "--", "true"}, {"up", ""}} {
		if code, _, stderr := h.run(context.Background(), args...); code != sandbox.ExitUsage {
			t.Errorf("%q: exit %d, %s", args, code, stderr)
		}
	}
}

func TestDaysInEveryDurationFlag(t *testing.T) {
	h := newCLIHarness(t)
	code, _, stderr := h.run(context.Background(), "up", "shop", "--ttl", "7d", "--idle-ttl", "1d12h", "--boot-timeout", "1d")
	if code != 0 {
		t.Fatalf("up: exit %d, %s", code, stderr)
	}
	reg, err := sandbox.ReadNamesRegistry(h.layout.NamesPath())
	if err != nil {
		t.Fatal(err)
	}
	inst, err := sandbox.ReadInstance(h.layout.InstanceJSONPath(reg.Names["shop"]))
	if err != nil || inst.TTL != "168h0m0s" || inst.IdleTTL != "36h0m0s" || inst.BootTimeout != "24h0m0s" {
		t.Errorf("stored ttl %q, idle-ttl %q, boot-timeout %q, %v", inst.TTL, inst.IdleTTL, inst.BootTimeout, err)
	}
	for _, args := range [][]string{{"up", "other", "--ttl", "xd"}, {"up", "other", "--boot-timeout", "0d"}, {"down", "shop", "--timeout", "-1d"}, {"down", "shop", "--timeout", "0"}} {
		if code, _, stderr := h.run(context.Background(), args...); code != sandbox.ExitUsage || !strings.Contains(stderr, args[2]) {
			t.Errorf("%q: exit %d, %s", args, code, stderr)
		}
	}
	if code, _, stderr := h.run(context.Background(), "down", "shop", "--timeout", "1d"); code != 0 {
		t.Errorf("down --timeout 1d: exit %d, %s", code, stderr)
	}
}

func TestDSNOfAStoppedSandbox(t *testing.T) {
	h := newCLIHarness(t)
	for _, args := range [][]string{{"up", "shop"}, {"down", "shop"}} {
		if code, _, stderr := h.run(context.Background(), args...); code != 0 {
			t.Fatal(stderr)
		}
	}
	code, stdout, stderr := h.run(context.Background(), "dsn", "shop")
	if code != sandbox.ExitRuntime || stdout != "" || !strings.Contains(stderr, "is not running") || !strings.Contains(stderr, "'up'") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// Who forgets --from gets no empty sandbox with the name of the file.
func TestUpRefusesTheNameOfAFile(t *testing.T) {
	h := newCLIHarness(t)
	for _, name := range []string{"shop.sql", "shop.sql.gz", "SHOP.SQL", "a.zip", "a.zst", "a.xz", "a.bz2"} {
		for _, args := range [][]string{{"up", name}, {"up", "--name", name, "--json"}} {
			code, stdout, stderr := h.run(context.Background(), args...)
			if code != sandbox.ExitUsage || stdout != "" || !strings.Contains(stderr, "up <name> --from "+name+"\n") {
				t.Errorf("%q: exit %d, %s%s", args, code, stdout, stderr)
			}
		}
	}
	if code, _, stderr := h.run(context.Background(), "up", "sql.shop"); code != 0 {
		t.Errorf("up sql.shop: exit %d, %s", code, stderr)
	}
}

// "--from "$DUMP"" with a variable that is not set would make an empty database.
func TestEmptyFileNamesAreRefused(t *testing.T) {
	h := newCLIHarness(t)
	jsonOf(t, h, "up", "shop", "--json")
	for _, args := range [][]string{
		{"up", "other", "--from", ""}, {"up", "other", "--from="}, {"up", "--name", ""},
		{"run", "--from", " ", "--", "true"}, {"sql", "shop", "--file", ""},
	} {
		code, stdout, stderr := h.run(context.Background(), args...)
		want := sandbox.ExitUsage
		if args[0] != "up" { // their other exit codes are those of the program they run
			want = 125
		}
		if code != want || stdout != "" || !strings.Contains(stderr, " is empty") || !strings.Contains(stderr, "variable") {
			t.Errorf("%q: exit %d, %s%s", args, code, stdout, stderr)
		}
	}
}

func TestDownAllGoesOnAfterAFailure(t *testing.T) {
	h := newCLIHarness(t)
	ctx := context.Background()
	for _, name := range []string{"bad1", "bad2", "good"} {
		jsonOf(t, h, "up", name, "--json")
	}
	reg, err := sandbox.ReadNamesRegistry(h.layout.NamesPath())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bad1", "bad2"} {
		if err := os.WriteFile(h.layout.InstanceJSONPath(reg.Names[name]), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	code, stdout, stderr := h.run(ctx, "down", "--all")
	if code == 0 || stdout != "Stopped sandbox good\n" || strings.Count(stderr, "bad1") == 0 || strings.Count(stderr, "bad2") == 0 {
		t.Errorf("down --all: exit %d\n%s%s", code, stdout, stderr)
	}
	code, stdout, stderr = h.run(ctx, "down", "--all", "--rm", "--json")
	out := decode(t, []byte(stdout))
	if removed := out["removed"].([]any); code == 0 || len(removed) != 1 || removed[0] != "good" || len(out["stopped"].([]any)) != 0 {
		t.Errorf("down --all --rm --json: exit %d, %v", code, out)
	}
	failed := out["failed"].([]any)
	if len(failed) != 2 {
		t.Fatalf("failed: %v", failed)
	}
	for i, name := range []string{"bad1", "bad2"} {
		if f := failed[i].(map[string]any); f["name"] != name || !strings.Contains(f["message"].(string), name) || f["reason"] != "" || !strings.Contains(stderr, name) {
			t.Errorf("failed: %v, stderr %q", f, stderr)
		}
	}
}

func TestMinFreeRAMTakesASize(t *testing.T) {
	h := newCLIHarness(t)
	h.mgr.AvailableRAMMB = func() (int64, error) { return 3000, nil }
	stored := func(name string) int {
		reg, err := sandbox.ReadNamesRegistry(h.layout.NamesPath())
		if err != nil {
			t.Fatal(err)
		}
		inst, err := sandbox.ReadInstance(h.layout.InstanceJSONPath(reg.Names[name]))
		if err != nil {
			t.Fatal(err)
		}
		return inst.MinFreeRAMMB
	}
	for name, tc := range map[string]struct {
		value string
		want  int
	}{"g": {"2G", 2048}, "m": {"2048m", 2048}, "k": {"1025K", 2}, "off": {"0", 0}} {
		if code, _, stderr := h.run(context.Background(), "up", name, "--min-free-ram", tc.value); code != 0 || stored(name) != tc.want {
			t.Errorf("--min-free-ram %s: exit %d, stored %d MB, %s", tc.value, code, stored(name), stderr)
		}
	}
	for _, value := range []string{"2048", "2", "1.5G", "-1G", "2T", "99999999999G", "2 G"} {
		if code, _, stderr := h.run(context.Background(), "up", "other", "--min-free-ram", value); code != sandbox.ExitUsage || !strings.Contains(stderr, "2G or 2048M") {
			t.Errorf("--min-free-ram %s: exit %d, %s", value, code, stderr)
		}
	}
	if code, _, stderr := h.run(context.Background(), "up", "other", "--min-free-ram", "3G"); code != sandbox.ExitRuntime || !strings.Contains(stderr, "--min-free-ram 3072M") {
		t.Errorf("too little memory: exit %d, %s", code, stderr)
	}
	if code, _, stderr := h.run(context.Background(), "run", "--min-free-ram", "2048", "--", "true"); ownCode(code, stderr) != sandbox.ExitUsage || !strings.Contains(stderr, "2G or 2048M") {
		t.Errorf("run: exit %d, %s", code, stderr)
	}
}
