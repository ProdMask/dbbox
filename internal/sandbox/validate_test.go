package sandbox

import (
	"errors"
	"strings"
	"testing"
)

func assertExitCode(t *testing.T, err error, want int) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error with exit code %d, got nil", want)
	}
	var ee *ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("expected *ExitError, got %T (%v)", err, err)
	}
	if ee.Code != want {
		t.Fatalf("got exit code %d, want %d (err: %v)", ee.Code, want, err)
	}
}

func TestValidateNameAndSnapshotName(t *testing.T) {
	valid := []string{
		"a",
		"0",
		"shop",
		"shop-dev",
		"shop_dev.v1",
		"A1._-b2",
		"console",
		"null",
		"com0",
		"com10",
		"lpt0",
		"lpt10",
		"a" + strings.Repeat("b", 62), // exact 63 chars
	}
	for _, name := range valid {
		if err := ValidateName(name); err != nil {
			t.Errorf("ValidateName(%q) unexpected error: %v", name, err)
		}
		if err := ValidateSnapshotName(name); err != nil {
			t.Errorf("ValidateSnapshotName(%q) unexpected error: %v", name, err)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"-leading",
		"_leading",
		".leading",
		"trailing.",
		"trailing ",
		"with space",
		"has:colon",
		"has/slash",
		`has\backslash`,
		"café",
		"a" + strings.Repeat("b", 63), // 64 chars (too long)
		// Windows reserved device names (bare and before dot, mixed case)
		"CON",
		"con",
		"Con.txt",
		"con.a.b",
		"PRN",
		"prn.log",
		"AUX",
		"aux.1",
		"NUL",
		"nul.json",
		"COM1",
		"com1",
		"com9.snap",
		"LPT1",
		"lpt5",
		"LPT9.bak",
	}
	for _, name := range invalid {
		assertExitCode(t, ValidateName(name), ExitUsage)
		assertExitCode(t, ValidateSnapshotName(name), ExitUsage)
	}

	// dbbox puts these into the names of unfinished snapshot folders.
	for _, name := range []string{"v1.old-schema", "load.tmp-2024", "v1.del-", "v1.OLD-x"} {
		assertExitCode(t, ValidateSnapshotName(name), ExitUsage)
		if err := ValidateName(name); err != nil {
			t.Errorf("ValidateName(%q) unexpected error: %v", name, err)
		}
	}
}

func TestValidateDBName(t *testing.T) {
	valid := []string{
		"app",
		"shop_dev",
		"DB_123",
		"_custom",
		strings.Repeat("a", 64),
	}
	for _, db := range valid {
		if err := ValidateDBName(db); err != nil {
			t.Errorf("ValidateDBName(%q) unexpected error: %v", db, err)
		}
	}

	invalid := []string{
		"",
		strings.Repeat("a", 65),
		"shop-dev",
		"shop.dev",
		"shop dev",
		"a/b",
		"mysql",
		"MYSQL",
		"sys",
		"Sys",
		"information_schema",
		"INFORMATION_SCHEMA",
		"performance_schema",
		"Performance_Schema",
		"_dbbox",
		"_DBBOX",
	}
	for _, db := range invalid {
		assertExitCode(t, ValidateDBName(db), ExitUsage)
	}
}

func TestEscapeGrantIdentifier(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"app", "app"},
		{"shop_dev", `shop\_dev`},
		{"a_b_c", `a\_b\_c`},
		{"100%_ok", `100\%\_ok`},
		{"__shop__", `\_\_shop\_\_`},
	}
	for _, tc := range cases {
		if got := EscapeGrantIdentifier(tc.in); got != tc.want {
			t.Errorf("EscapeGrantIdentifier(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestValidateTimezone(t *testing.T) {
	valid := []string{
		"SYSTEM",
		"+00:00",
		"+02:00",
		"-05:00",
		"+05:30",
		"+05:45",
		"-13:59",
		"+14:00",
		"+13:59",
		"-12:00",
	}
	for _, tz := range valid {
		if err := ValidateTimezone(tz); err != nil {
			t.Errorf("ValidateTimezone(%q) unexpected error: %v", tz, err)
		}
	}

	invalid := []string{
		"",
		"-00:00",
		"system",
		"UTC",
		"Z",
		"America/New_York",
		"Europe/Athens",
		"+14:01",
		"+14:59",
		"-14:00",
		"-14:01",
		"+15:00",
		"-15:00",
		"+00:60",
		"-01:60",
		"+5:00",
		"00:00",
		"+0500",
		" +00:00",
	}
	for _, tz := range invalid {
		err := ValidateTimezone(tz)
		assertExitCode(t, err, ExitUsage)
		var ee *ExitError
		if errors.As(err, &ee) && ee.Hint == "" {
			t.Errorf("ValidateTimezone(%q) expected actionable Hint, got empty", tz)
		}
	}

	negZeroErr := ValidateTimezone("-00:00")
	assertExitCode(t, negZeroErr, ExitUsage)
	var negZeroEE *ExitError
	if !errors.As(negZeroErr, &negZeroEE) || !strings.Contains(negZeroEE.Hint, "+00:00") {
		t.Fatalf("ValidateTimezone(\"-00:00\") expected +00:00 hint, got %v", negZeroErr)
	}
}

func TestValidateEngineSpec(t *testing.T) {
	valid := []struct {
		raw  string
		want EngineSpec
	}{
		{"mysql@8.4", EngineSpec{Family: "mysql", Version: "8.4"}},
		{"mysql@8.0", EngineSpec{Family: "mysql", Version: "8.0"}},
		{"mysql@8.4.13", EngineSpec{Family: "mysql", Version: "8.4.13"}},
		{"mysql@8.0.0", EngineSpec{Family: "mysql", Version: "8.0.0"}},
		{"mariadb@11.8", EngineSpec{Family: "mariadb", Version: "11.8"}},
		{"mariadb@10.11", EngineSpec{Family: "mariadb", Version: "10.11"}},
		{"mariadb@11.8.2", EngineSpec{Family: "mariadb", Version: "11.8.2"}},
		{"mariadb@10.11.11", EngineSpec{Family: "mariadb", Version: "10.11.11"}},
		{"MySQL@8.4", EngineSpec{Family: "mysql", Version: "8.4"}},
	}
	for _, tc := range valid {
		got, err := ValidateEngineSpec(tc.raw)
		if err != nil {
			t.Errorf("ValidateEngineSpec(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ValidateEngineSpec(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"mysql",
		"mariadb",
		"@8.4",
		"mysql@",
		"mysql@8.4@1",
		" mysql@8.4",
		"mysql@8.4 ",
		"postgres@16",
		"sqlite@3.45",
		"mysql@5.7",
		"mysql@9.0",
		"mysql@8",
		"mysql@8.4.",
		"mysql@8.4.01",
		"mysql@8.4.1.2.3",
		"mysql@8.4.abc",
		"mysql@8.4-rc1",
		"mariadb@10.6",
		"mariadb@11.4",
		"mariadb@11.8.x",
	}
	for _, raw := range invalid {
		_, err := ValidateEngineSpec(raw)
		assertExitCode(t, err, ExitUsage)
	}
}

func TestValidateRAMSize(t *testing.T) {
	valid := []struct {
		raw  string
		want int64
	}{
		{"16M", 16 << 20},
		{"64M", 64 << 20},
		{"128m", 128 << 20},
		{"1G", 1 << 30},
		{"2g", 2 << 30},
		{"16384K", 16 << 20},
		{"64G", 64 << 30},
	}
	for _, tc := range valid {
		got, err := ValidateRAMSize(tc.raw)
		if err != nil {
			t.Errorf("ValidateRAMSize(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ValidateRAMSize(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"0M",
		"-64M",
		"8M",
		"15M",
		"16383K",
		"65G",
		"99999999999999G",
		"64",
		"64MB",
		"1.5G",
		"1T",
		" 64M",
	}
	for _, raw := range invalid {
		_, err := ValidateRAMSize(raw)
		assertExitCode(t, err, ExitUsage)
	}
}

func TestValidatePort(t *testing.T) {
	for _, p := range []int{0, 1024, 3306, 23100, 65535} {
		if err := ValidatePort(p); err != nil {
			t.Errorf("ValidatePort(%d) unexpected error: %v", p, err)
		}
	}
	for _, p := range []int{-1, 1, 80, 1023, 65536, 100000} {
		assertExitCode(t, ValidatePort(p), ExitUsage)
	}
}
