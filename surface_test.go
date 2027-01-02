package dbbox

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Nobody outside this module can name a type of an internal package, so none may
// be part of what the public packages export.
func TestPublicPackagesExportNoInternalTypes(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("needs the go command")
	}
	public := []string{"github.com/ProdMask/dbbox", "github.com/ProdMask/dbbox/cli"}
	list, err := exec.Command("go", append([]string{"list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}"}, public...)...).Output()
	if err != nil {
		t.Fatal(err)
	}
	compiled := map[string]string{}
	for line := range strings.Lines(string(list)) {
		path, file, _ := strings.Cut(strings.TrimSpace(line), "\t")
		compiled[path] = file
	}
	imp := importer.ForCompiler(token.NewFileSet(), "gc", func(path string) (io.ReadCloser, error) { return os.Open(compiled[path]) })
	for _, path := range public {
		pkg, err := imp.Import(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range pkg.Scope().Names() {
			if ast.IsExported(name) {
				checkExported(t, path+"."+name, pkg.Scope().Lookup(name).Type(), map[types.Type]bool{})
			}
		}
	}
}

// The program in the package comment must compile.
func TestProgramInPackageComment(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("needs the go command")
	}
	file, err := parser.ParseFile(token.NewFileSet(), "doc.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	var program strings.Builder
	for line := range strings.Lines(file.Doc.Text()) {
		if program.Len() == 0 && line != "\tpackage main\n" {
			continue
		}
		if !strings.HasPrefix(line, "\t") && line != "\n" {
			break
		}
		program.WriteString(strings.TrimPrefix(line, "\t"))
	}
	path := filepath.Join(t.TempDir(), "main.go")
	if err := os.WriteFile(path, []byte(program.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "vet", path).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, program.String())
	}
}

func checkExported(t *testing.T, where string, typ types.Type, seen map[types.Type]bool) {
	t.Helper()
	if seen[typ] {
		return
	}
	seen[typ] = true
	switch typ := typ.(type) {
	case *types.Alias:
		checkExported(t, where, types.Unalias(typ), seen)
	case *types.Named:
		if pkg := typ.Obj().Pkg(); pkg != nil {
			if strings.Contains(pkg.Path(), "/internal/") {
				t.Errorf("%s shows the internal type %s", where, typ)
				return
			}
			if !strings.HasPrefix(pkg.Path(), "github.com/ProdMask/dbbox") {
				return
			}
		}
		for i := range typ.NumMethods() {
			if m := typ.Method(i); m.Exported() {
				checkExported(t, where+"."+m.Name(), m.Type(), seen)
			}
		}
		checkExported(t, where, typ.Underlying(), seen)
	case *types.Struct:
		for i := range typ.NumFields() {
			if f := typ.Field(i); f.Exported() {
				checkExported(t, where+"."+f.Name(), f.Type(), seen)
			}
		}
	case *types.Interface:
		for i := range typ.NumMethods() {
			checkExported(t, where+"."+typ.Method(i).Name(), typ.Method(i).Type(), seen)
		}
	case *types.Signature:
		for _, vars := range []*types.Tuple{typ.Params(), typ.Results()} {
			for i := range vars.Len() {
				checkExported(t, where, vars.At(i).Type(), seen)
			}
		}
	case *types.Map:
		checkExported(t, where, typ.Key(), seen)
		checkExported(t, where, typ.Elem(), seen)
	case interface{ Elem() types.Type }: // pointer, slice, array, channel
		checkExported(t, where, typ.Elem(), seen)
	}
}
