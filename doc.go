// Package dbbox runs local MySQL and MariaDB servers for development and tests,
// without Docker. It is what the dbbox command is made of.
//
//	package main
//
//	import (
//		"context"
//		"fmt"
//		"log"
//
//		"github.com/ProdMask/dbbox"
//	)
//
//	func main() {
//		dbbox.RunIfSupervisor() // always first
//		box, err := dbbox.New(dbbox.Options{})
//		if err != nil {
//			log.Fatal(err)
//		}
//		if _, err := box.Up(context.Background(), dbbox.UpOptions{Name: "shop", Engine: "mysql@8.4"}); err != nil {
//			log.Fatal(err)
//		}
//		dsn, err := box.DSN(context.Background(), "shop", dbbox.DSNOptions{Format: dbbox.FormatGo})
//		if err != nil {
//			log.Fatal(err)
//		}
//		fmt.Println(dsn) // for sql.Open("mysql", dsn)
//	}
//
// A sandbox is one server with its own data folder, port and passwords. It keeps
// running when your program ends, until somebody calls Down. The first Up for an
// engine downloads the server, some hundred MB; later ones find it in the cache.
//
// A sandbox is not a security boundary: the server runs with the rights of your
// user account, and every program on this computer can reach its port.
//
// # RunIfSupervisor comes first
//
// Each sandbox is watched by a copy of your program in the background. So main,
// and TestMain in tests, must call RunIfSupervisor before anything else. In that
// copy it does the work and never returns. Without it Up fails, and the copy first
// does again all that your program does before Up.
//
// # Names
//
// Calls take the name of a sandbox. An empty name is an error; only the dbbox
// command takes the name of the current folder then.
//
// # Environment variables
//
// Where an option is empty, the package reads the variables of the dbbox command.
// An option that you set wins.
//
//	Options.StateDir     DBBOX_HOME
//	Options.CacheDir     DBBOX_CACHE, DBBOX_HOME
//	Options.MirrorURL    DBBOX_MIRROR_URL
//	Options.Offline      DBBOX_OFFLINE
//	UpOptions.Engine     DBBOX_ENGINE, only for a new sandbox
//	UpOptions.EngineDir  DBBOX_ENGINE_DIR, only for a new sandbox, and when Engine is
//	                     empty or the server in that folder is the one it asks for
//
// # Stability
//
// Before version 1.0 this API can change in every minor version.
package dbbox
