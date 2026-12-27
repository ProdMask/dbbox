package manager_test

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/manager"
)

func ExampleNew() {
	root, err := os.MkdirTemp("", "dbbox-example-*")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(root) }()

	mgr, err := manager.New(sandbox.Options{
		CacheDir:   filepath.Join(root, "cache"),
		StateDir:   filepath.Join(root, "state"),
		RuntimeDir: filepath.Join(root, "run"),
		SelfCmd:    []string{"__supervise"},
	})
	if err != nil {
		panic(err)
	}

	opts := manager.DefaultUpOptions()
	opts.Name = "shop"
	opts.Engine = "mysql@8.4"
	fmt.Println(mgr != nil, opts.Name, opts.Engine, opts.StripDefiner)
	// Output:
	// true shop mysql@8.4 true
}
