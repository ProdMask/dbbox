package sandbox

import "testing"

func TestCompareVersions(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"8.4.13", "8.4.13", 0},
		{"8.4.9", "8.4.13", -1},
		{"11.8.10", "11.8.9", 1},
		{"11.8", "11.8.1", -1},
		{"10.11.20", "11.8.1", -1},
		{"8.4.13", "8.4.13.1", -1},
		{"8.4.13.2", "8.4.13.10", -1},
		{"8.4.14", "8.4.13.2", 1},
	} {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("%s and %s: %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
	if got := VersionSeries("10.11.20"); got != "10.11" {
		t.Errorf("series %q", got)
	}
}

func TestVersionMatches(t *testing.T) {
	for _, tc := range []struct {
		version, requested string
		want               bool
	}{
		{"8.4.13", "", true},
		{"8.4.13", "8.4", true},
		{"8.4.13.1", "8.4", true},
		{"8.40.1", "8.4", false},
		{"8.0.46", "8.4", false},
		{"8.4.13", "8.4.13", true},
		{"8.4.13", "8.4.1", false},
		{"8.4.13", "8.4.14", false},
		{"8.4.13.1", "8.4.13", false},
		{"8.4.13.1", "8.4.13.1", true},
		{"8.4.13.1", "8.4.13.2", false},
		{"8.4.13", "8.4.13.1", false},
	} {
		if got := VersionMatches(tc.version, tc.requested); got != tc.want {
			t.Errorf("VersionMatches(%q, %q) = %v, want %v", tc.version, tc.requested, got, tc.want)
		}
	}
}

func TestPatchVersion(t *testing.T) {
	for in, want := range map[string]string{"8.4.13.1": "8.4.13", "8.4.13": "8.4.13", "8.4": "8.4", "": ""} {
		if got := PatchVersion(in); got != want {
			t.Errorf("PatchVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidateEngineSpecWithUpdateNumber(t *testing.T) {
	spec, err := ValidateEngineSpec("mysql@8.4.13.1")
	if err != nil || spec.Version != "8.4.13.1" || spec.String() != "mysql@8.4.13.1" {
		t.Errorf("got %+v, %v", spec, err)
	}
	for _, bad := range []string{"mysql@8.4.13.", "mysql@8.4.13.x", "mysql@8.4.13.1.2", "mysql@8.4.13.-1", "mysql@8.4..1", "mariadb@11.8.10.1"} {
		if _, err := ValidateEngineSpec(bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}
