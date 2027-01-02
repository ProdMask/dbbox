package engine

import (
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// The vendor's sample database `test` is dropped on first boot. That must
// happen before the application database is created, or "--db test" ends up
// with no database at all.
func TestBootstrapSQLKeepsApplicationDatabaseNamedTest(t *testing.T) {
	creds := sandbox.Credentials{
		AdminUser: "dbbox_admin", AdminPassword: strings.Repeat("a", 32),
		RWUser: "dbbox_rw", RWPassword: strings.Repeat("b", 32),
		ROUser: "dbbox_ro", ROPassword: strings.Repeat("c", 32),
	}
	for _, family := range []string{"mysql", "mariadb"} {
		for _, db := range []string{"test", "TEST"} {
			drv, err := DriverFor(family)
			if err != nil {
				t.Fatal(err)
			}
			out, err := drv.GenerateBootstrapSQL(sandbox.Instance{Database: db, OwnerID: strings.Repeat("0", 32)}, creds)
			if err != nil {
				t.Fatal(err)
			}
			drop := strings.Index(out, "DROP DATABASE IF EXISTS `test`")
			create := strings.Index(out, "CREATE DATABASE IF NOT EXISTS `"+db+"`")
			if drop < 0 || create < 0 || drop > create {
				t.Errorf("%s --db %s: drop at %d, create at %d; want drop first", family, db, drop, create)
			}
		}
	}
}

// MySQL keeps one connection slot free, but only for accounts with
// CONNECTION_ADMIN, which is part of ALL PRIVILEGES. Without it "down" can't log
// in when all slots are taken.
func TestMySQLAdminCanUseReservedConnection(t *testing.T) {
	b := bootstrapSQL(t, "mysql", "app")
	if want := "GRANT ALL PRIVILEGES ON *.* TO 'dbbox_admin'@'127.0.0.1' WITH GRANT OPTION;"; !strings.Contains(b, want) {
		t.Errorf("%q is missing in\n%s", want, b)
	}
}
