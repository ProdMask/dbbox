package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The release archives must contain the licence of every library in the program.
func TestThirdPartyLicensesNamesEveryModule(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	licenses, err := os.ReadFile("../../THIRD_PARTY_LICENSES")
	if err != nil {
		t.Fatal(err)
	}
	modules := regexp.MustCompile(`(?m)^(?:require )?\s*(\S+\.\S+/\S+ v\S+)`).FindAllStringSubmatch(string(mod), -1)
	if len(modules) == 0 {
		t.Fatal("no modules found in go.mod")
	}
	for _, m := range modules {
		if !strings.Contains(string(licenses), m[1]) {
			name, version, _ := strings.Cut(m[1], " ")
			t.Errorf("THIRD_PARTY_LICENSES doesn't name %s %s. Replace the old version everywhere in that file, and the license text, too, "+
				"if it is not the same any more in the folder that 'go list -m -f {{.Dir}} %s' prints.", name, version, name)
		}
	}
}
