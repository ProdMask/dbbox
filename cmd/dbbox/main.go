package main

import (
	"fmt"
	"os"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version" || os.Args[1] == "-v") {
		fmt.Printf("dbbox %s\n", sandbox.Version)
		return
	}

	fmt.Fprintf(os.Stdout, "dbbox %s — Docker-less local MySQL & MariaDB sandboxes (by ProdMask)\n", sandbox.Version)
	fmt.Fprintln(os.Stdout, "Usage: dbbox <version>")
}
