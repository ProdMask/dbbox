package cli_test

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
)

// jsonOf runs a command that must succeed and returns its JSON.
func jsonOf(t *testing.T, h *cliHarness, args ...string) map[string]any {
	t.Helper()
	code, stdout, stderr := h.run(context.Background(), args...)
	if code != sandbox.ExitOK {
		t.Fatalf("%q: exit %d, %s", args, code, stderr)
	}
	return decode(t, []byte(stdout))
}

func decode(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%v in %s", err, raw)
	}
	if out["schema_version"] != 1.0 {
		t.Errorf("schema_version is %v in %s", out["schema_version"], raw)
	}
	return out
}

func fields(v any) []string { return slices.Sorted(maps.Keys(v.(map[string]any))) }

func TestSandboxHasOneFormInJSON(t *testing.T) {
	h := newCLIHarness(t)
	first := func(out map[string]any) map[string]any { return out["sandboxes"].([]any)[0].(map[string]any) }

	up := jsonOf(t, h, "up", "--name", "shop", "--json")
	inspect := jsonOf(t, h, "inspect", "shop", "--json")["sandbox"].(map[string]any)
	ls := first(jsonOf(t, h, "ls", "--json"))
	if want := fields(up["sandbox"]); !slices.Equal(fields(inspect), want) || !slices.Equal(fields(ls), want) {
		t.Errorf("fields of up %q\ninspect %q\nls %q", want, fields(inspect), fields(ls))
	}
	if up["action"] != "created" || inspect["port"] == 0.0 || inspect["dsn_redacted"] == "" || inspect["pid"] == 0.0 {
		t.Errorf("up: action %v, instance %v", up["action"], inspect)
	}
	if got := jsonOf(t, h, "up", "--name", "shop", "--json")["action"]; got != "attached" {
		t.Errorf("second up: action %v", got)
	}

	jsonOf(t, h, "down", "shop", "--json")
	for name, inst := range map[string]map[string]any{
		"ls":      first(jsonOf(t, h, "ls", "--json")),
		"inspect": jsonOf(t, h, "inspect", "shop", "--json")["sandbox"].(map[string]any),
	} {
		if inst["state"] != "stopped" || inst["port"] != 0.0 || inst["pid"] != 0.0 || inst["dsn_redacted"] != "" || inst["dsn_ro_redacted"] != "" {
			t.Errorf("%s of a stopped sandbox: %v", name, inst)
		}
	}
	for _, args := range [][]string{{"ls"}, {"inspect", "shop"}} {
		if _, text, _ := h.run(context.Background(), args...); strings.Contains(text, "23101") || strings.Contains(text, "DSN") {
			t.Errorf("%q shows the port of a stopped sandbox:\n%s", args, text)
		}
	}

	if got := jsonOf(t, h, "up", "--name", "shop", "--json")["action"]; got != "started" {
		t.Errorf("up of a stopped sandbox: action %v", got)
	}
	if got := jsonOf(t, h, "up", "--name", "shop", "--recreate", "--json")["action"]; got != "recreated" {
		t.Errorf("up --recreate: action %v", got)
	}
}

func TestSnapshotsInJSON(t *testing.T) {
	t.Setenv("DBBOX_FORCE_COPY", "1")
	h := newCLIHarness(t)
	jsonOf(t, h, "up", "--name", "shop", "--json")

	save := jsonOf(t, h, "snap", "save", "shop", "clean", "--note", "n", "--json")
	want := []string{"copy_method", "created_at", "database", "engine", "file_count", "full_checksums", "name", "note", "provenance", "total_bytes", "version"}
	for name, snap := range map[string]any{
		"save":    save["snapshot"],
		"restore": jsonOf(t, h, "snap", "restore", "shop", "clean", "--json")["snapshot"],
		"ls":      jsonOf(t, h, "snap", "ls", "shop", "--json")["snapshots"].([]any)[0],
		"inspect": jsonOf(t, h, "inspect", "shop", "--json")["snapshots"].([]any)[0],
	} {
		if !slices.Equal(fields(snap), want) {
			t.Errorf("%s: fields %q, want %q", name, fields(snap), want)
		}
	}
	if want := []string{"copy_method", "duration_ms", "restarted", "sandbox_name", "schema_version", "snapshot", "was_running"}; !slices.Equal(fields(save), want) {
		t.Errorf("snap save: fields %q, want %q", fields(save), want)
	}

	for _, args := range [][]string{{"up", "--name", "shop"}, {"inspect", "shop"}, {"snap", "ls", "shop"}, {"snap", "save", "shop", "two"}, {"snap", "restore", "shop", "two"}} {
		if _, text, _ := h.run(context.Background(), args...); !strings.Contains(text, "full copy") || strings.Contains(text, "CoW") || strings.Contains(text, "ackend") {
			t.Errorf("%q:\n%s", args, text)
		}
	}
}

func TestRemovedIsAList(t *testing.T) {
	h := newCLIHarness(t)
	for _, name := range []string{"one", "two"} {
		jsonOf(t, h, "up", "--name", name, "--json")
	}
	jsonOf(t, h, "snap", "save", "one", "clean", "--json")
	for _, args := range [][]string{{"snap", "ls", "one", "--json"}, {"snap", "save", "one", "other", "--json"}, {"snap", "restore", "one", "other", "--json"}, {"snap", "rm", "one", "other", "--json"}} {
		if got := jsonOf(t, h, args...)["sandbox_name"]; got != "one" {
			t.Errorf("%q: sandbox_name is %v", args, got)
		}
	}
	for _, tc := range []struct {
		want string
		args []string
	}{
		{"clean", []string{"snap", "rm", "one", "clean", "--json"}},
		{"one", []string{"rm", "one", "--force", "--json"}},
		{"two", []string{"down", "two", "--rm", "--json"}},
	} {
		removed, _ := jsonOf(t, h, tc.args...)["removed"].([]any)
		if len(removed) != 1 || removed[0] != tc.want {
			t.Errorf("%q: removed is %v", tc.args, removed)
		}
	}
}

func TestEnginesHaveOneFormInJSON(t *testing.T) {
	h := newCLIHarness(t)
	first := func(list any) map[string]any {
		t.Helper()
		items, _ := list.([]any)
		if len(items) == 0 {
			t.Fatalf("no engine in %v", list)
		}
		return items[0].(map[string]any)
	}
	install := jsonOf(t, h, "engine", "install", "mysql@8.4", "--json")
	if got := first(install["installed"]); install["action"] != "installed" || got["engine"] != "mysql" || got["version"] != "8.4.13" ||
		got["platform"] != runtime.GOOS+"/"+runtime.GOARCH || got["engine_dir"] != h.engMgr.baseDir || got["complete"] != true {
		t.Errorf("engine install: %v", install)
	}
	if again := jsonOf(t, h, "engine", "install", "mysql@8.4", "--json"); again["action"] != "present" || len(again["installed"].([]any)) != 1 {
		t.Errorf("second engine install: %v", again)
	}

	h.engMgr.installed[0].SHA256 = "ab12"
	want := []string{"complete", "engine", "engine_dir", "installed_at", "platform", "sha256", "version"}
	for name, got := range map[string]map[string]any{
		"install": first(jsonOf(t, h, "engine", "install", "mysql@8.4", "--json")["installed"]),
		"ls":      first(jsonOf(t, h, "engine", "ls", "--json")["installed"]),
		"verify":  first(jsonOf(t, h, "engine", "verify", "--json")["verified"]),
	} {
		if !slices.Equal(fields(got), want) {
			t.Errorf("engine %s: fields %q, want %q", name, fields(got), want)
		}
	}
	if _, text, _ := h.run(context.Background(), "engine", "ls"); !strings.Contains(text, "mysql@8.4.13") || strings.Contains(text, "VERIFIED") || strings.Contains(text, "mysql-8.4.13") {
		t.Errorf("engine ls:\n%s", text)
	}

	out := jsonOf(t, h, "engine", "rm", "mysql@8.4", "--json")
	if removed := out["removed"].([]any); len(removed) != 1 || removed[0] != "mysql@8.4.13" {
		t.Errorf("engine rm: %v", out)
	}

	h.engMgr.installed = []engine.InstalledEngine{{Key: "mysql-8.0.46-linux-amd64", Family: "mysql", Version: "8.0.46", OS: "linux", Arch: "amd64", BaseDir: "x"}}
	half := first(jsonOf(t, h, "engine", "ls", "--json")["installed"])
	if want := []string{"complete", "engine", "engine_dir", "platform", "version"}; !slices.Equal(fields(half), want) || half["complete"] != false {
		t.Errorf("an engine that is not completely unpacked: %v", half)
	}

	hints := 0
	for _, series := range jsonOf(t, h, "engine", "ls", "--available", "--json")["available"].([]any) {
		s := series.(map[string]any)
		if want := []string{"default_version", "engine", "platforms", "series", "spec"}; !slices.Equal(fields(s), want) {
			t.Errorf("engine ls --available: fields %q, want %q", fields(s), want)
		}
		for _, p := range s["platforms"].([]any) {
			if p := p.(map[string]any); p["remediation"] != nil || p["system_only"] == true && p["hint"] == nil {
				t.Errorf("engine ls --available: %v", p)
			} else if p["hint"] != nil {
				hints++
			}
		}
	}
	if hints == 0 {
		t.Error("no platform has a hint")
	}
}

func TestDSNInJSON(t *testing.T) {
	h := newCLIHarness(t)
	jsonOf(t, h, "up", "--name", "shop", "--json")
	out := jsonOf(t, h, "dsn", "shop", "--json")
	if _, has := out["password"]; has || out["password_included"] != false || out["dsn"] == "" {
		t.Errorf("dsn --json: %v", out)
	}
	if out = jsonOf(t, h, "dsn", "shop", "--json", "--with-password"); out["password_included"] != true || out["password"] == nil {
		t.Errorf("dsn --json --with-password: %v", out)
	}
	if code, _, _ := h.run(context.Background(), "dsn", "shop", "--json", "--format", "go"); code != sandbox.ExitUsage {
		t.Errorf("--json with another format: exit %d", code)
	}
}

// A .env file made with this must work for programs that only read DATABASE_URL.
func TestDSNForFilesHasDatabaseURL(t *testing.T) {
	h := newCLIHarness(t)
	jsonOf(t, h, "up", "--name", "shop", "--json")
	for format, want := range map[string]string{"env": "DATABASE_URL=mysql://dbbox_rw:", "shell": "export DATABASE_URL='mysql://dbbox_rw:"} {
		_, with, _ := h.run(context.Background(), "dsn", "shop", "--format", format, "--with-password")
		if !strings.Contains("\n"+with, "\n"+want) || !strings.Contains(with, "MYSQL_PWD=") {
			t.Errorf("--format %s --with-password:\n%s", format, with)
		}
		_, without, _ := h.run(context.Background(), "dsn", "shop", "--format", format)
		if strings.Contains(without, "DATABASE_URL") || strings.Contains(without, "MYSQL_PWD") {
			t.Errorf("--format %s without the password:\n%s", format, without)
		}
	}
}

func TestStatusFileHasAVersion(t *testing.T) {
	h := newCLIHarness(t)
	file := filepath.Join(h.rootDir, "status.json")
	h.run(context.Background(), "run", "--sandbox-status-file", file)
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	decode(t, raw)
}
