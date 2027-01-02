package dbbox_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/ProdMask/dbbox"
)

// Tests that need a database start it in TestMain. The server keeps running after
// the tests, so the next run starts at once. "go test ./..." runs several packages at
// the same time: with the same name they share one server and its data.
func ExampleRunIfSupervisor_testMain() {
	// Write it as func TestMain(m *testing.M).
	_ = func(m *testing.M) {
		dbbox.RunIfSupervisor()

		ctx := context.Background()
		box, err := dbbox.New(dbbox.Options{Progress: os.Stderr})
		if err != nil {
			log.Fatal(err)
		}
		if _, err := box.Up(ctx, dbbox.UpOptions{Name: "shop-tests", Engine: "mariadb@11.8"}); err != nil {
			log.Fatal(err)
		}
		dsn, err := box.DSN(ctx, "shop-tests", dbbox.DSNOptions{Format: dbbox.FormatGo})
		if err != nil {
			log.Fatal(err)
		}
		_ = os.Setenv("TEST_DSN", dsn)
		os.Exit(m.Run())
	}
}

// A program with sandboxes of its own. It shares the downloaded servers with the
// dbbox command, and loads only dumps that have passed its check.
func ExampleLoadGate() {
	dbbox.RunIfSupervisor()

	// Not os.UserConfigDir: Windows can copy that folder over the network.
	local, err := os.UserCacheDir()
	if err != nil {
		log.Fatal(err)
	}
	box, err := dbbox.New(dbbox.Options{
		StateDir: filepath.Join(local, "myapp", "sandboxes"),
		LoadGate: func(ctx context.Context, dump string, _ dbbox.GateOptions) (dbbox.GateResult, error) {
			if dump == "-" {
				return dbbox.GateResult{}, errors.New("give a file, standard input can't be checked")
			}
			if err := exec.CommandContext(ctx, "myapp-scan", dump).Run(); err != nil {
				return dbbox.GateResult{}, fmt.Errorf("it has personal data: %w", err)
			}
			return dbbox.GateResult{Provenance: "scanned by myapp"}, nil
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	_, err = box.Up(context.Background(), dbbox.UpOptions{Name: "shop", From: "shop.sql.gz"})
	if err != nil {
		log.Fatal(err)
	}
}

// The first call loads the dump, all others only make sure that the server runs. If a
// program was killed while it loaded the dump, the next call starts from the beginning:
// with Recreate. It also deletes a sandbox that another program has made meanwhile, so
// only one of several programs should do that.
func ExampleError() {
	up := func(ctx context.Context, box *dbbox.Manager) error {
		opts := dbbox.UpOptions{Name: "shop", From: "shop.sql.gz"}
		_, err := box.Up(ctx, opts)
		var e *dbbox.Error
		if errors.As(err, &e) {
			switch e.Reason {
			case dbbox.ReasonExists:
				opts.From = ""
				_, err = box.Up(ctx, opts)
			case dbbox.ReasonNotLoaded:
				opts.Recreate = true
				_, err = box.Up(ctx, opts)
			}
		}
		return err
	}
	_ = up
}

// A server for one command. It is deleted when the command has ended.
func ExampleManager_Run() {
	dbbox.RunIfSupervisor()

	box, err := dbbox.New(dbbox.Options{})
	if err != nil {
		log.Fatal(err)
	}
	opts := dbbox.UpOptions{Engine: "mysql@8.4", From: "schema.sql"}
	err = box.Run(context.Background(), opts, func(db dbbox.UpResult, env []string) error {
		fmt.Println("port", db.Port)
		cmd := exec.Command("npm", "test")
		cmd.Env = append(os.Environ(), env...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()
	})
	if err != nil {
		log.Fatal(err)
	}
}
