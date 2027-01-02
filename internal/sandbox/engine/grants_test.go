package engine

import (
	"regexp"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func bootstrapSQL(t *testing.T, family, db string) string {
	t.Helper()
	drv, err := DriverFor(family)
	if err != nil {
		t.Fatal(err)
	}
	out, err := drv.GenerateBootstrapSQL(sandbox.Instance{Database: db, OwnerID: strings.Repeat("0", 32)}, sandbox.Credentials{
		AdminPassword: strings.Repeat("a", 32), RWPassword: strings.Repeat("b", 32), ROPassword: strings.Repeat("c", 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// grantMatches applies the pattern of a GRANT the way the servers do.
func grantMatches(pattern, db string) bool {
	var re strings.Builder
	re.WriteString("(?i)^")
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			i++
			re.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		case '_':
			re.WriteString(".")
		case '%':
			re.WriteString(".*")
		default:
			re.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		}
	}
	return regexp.MustCompile(re.String() + "$").MatchString(db)
}

func TestGrantsOfTheReadWriteAccount(t *testing.T) {
	onDatabase := regexp.MustCompile("(?m)^GRANT (.*) ON `(.*)`\\.\\* TO 'dbbox_(rw|ro)'@'(.*)';$")
	for _, family := range []string{"mysql", "mariadb"} {
		for _, db := range []string{"app", "test", "shop_dev", "_", "_d", "_dbbo", "m", "mysq", "sy", "information", "performance"} {
			var rw []string
			for _, m := range onDatabase.FindAllStringSubmatch(bootstrapSQL(t, family, db), -1) {
				if m[3] == "ro" {
					if m[1] != "SELECT, SHOW VIEW" || !grantMatches(m[2], db) || grantMatches(m[2], db+"_x") {
						t.Errorf("%s --db %s: dbbox_ro got %s on %s", family, db, m[1], m[2])
					}
					continue
				}
				if m[4] == "127.0.0.1" {
					rw = append(rw, m[2])
				}
			}
			may := func(name string) bool {
				for _, p := range rw {
					if grantMatches(p, name) {
						return true
					}
				}
				return false
			}
			for _, name := range []string{db, "test_app", "prisma_migrate_shadow_db_4b1c"} {
				if !may(name) {
					t.Errorf("%s --db %s: dbbox_rw can't use %s", family, db, name)
				}
			}
			switch strings.ToLower(db) {
			case "information", "performance":
			default:
				if !may(db + "_test") {
					t.Errorf("%s --db %s: dbbox_rw can't use %s_test", family, db, db)
				}
			}
			for _, name := range []string{"_dbbox", "_DBBOX", "mysql", "sys", "information_schema", "performance_schema", "other", "xtest_app"} {
				if may(name) {
					t.Errorf("%s --db %s: dbbox_rw may use %s (%q)", family, db, name, rw)
				}
			}
		}
	}
}
