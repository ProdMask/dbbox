package supervisor

import (
	"os"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestShutdownLogged(t *testing.T) {
	const (
		mysqlReady = "2026-12-27T15:10:46.498705Z 0 [System] [MY-010931] [Server] /opt/mysql/bin/mysqld: ready for connections. Version: '8.4.13'  socket: ''  port: 23100  MySQL Community Server - GPL.\n"
		mysqlAsked = "2026-12-27T15:10:51.394425Z 14 [System] [MY-013172] [Server] Received SHUTDOWN from user dbbox_admin. Shutting down mysqld (Version: 8.4.13).\n"
		mysqlEnd   = "2026-12-27T15:10:52.367317Z 0 [System] [MY-010910] [Server] /opt/mysql/bin/mysqld: Shutdown complete (mysqld 8.4.13)  MySQL Community Server - GPL.\n" +
			"2026-12-27T15:10:52.368082Z 0 [System] [MY-015016] [Server] MySQL Server - end.\n"
		mariaReady = "2026-12-27 17:11:26 0 [Note] /usr/sbin/mariadbd: ready for connections.\nVersion: '11.8.9-MariaDB'  socket: ''  port: 23100  MariaDB Server\n"
		mariaEnd   = "2026-12-27 17:12:26 0 [Note] /usr/sbin/mariadbd: Shutdown complete\n"
	)
	for name, tc := range map[string]struct {
		log  string
		want bool
	}{
		"mysql":                        {mysqlReady + mysqlAsked + mysqlEnd, true},
		"mariadb":                      {mariaReady + mariaEnd, true},
		"still shutting down":          {mysqlReady + mysqlAsked, false},
		"only the run before":          {mysqlReady + mysqlEnd + mysqlReady + mysqlAsked, false},
		"mariadb, only the run before": {mariaReady + mariaEnd + mariaReady, false},
		"long log":                     {mariaReady + strings.Repeat("noise\n", 5000) + mariaEnd, true},
		"empty":                        {"", false},
	} {
		fix := newTestFixture(t)
		inst := fix.createInstance(t, "shop", func(*sandbox.Instance) {})
		if err := os.WriteFile(fix.layout.ErrorLogPath(inst.ID), []byte(tc.log), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := fix.newManager().shutdownLogged(inst.ID); got != tc.want {
			t.Errorf("%s: shutdownLogged = %v, want %v", name, got, tc.want)
		}
	}
}
