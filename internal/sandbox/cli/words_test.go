package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// People read "sandbox" everywhere. "instance" is a word of the code and of files.
func TestMessagesSaySandbox(t *testing.T) {
	word := regexp.MustCompile(`(?i)\binstances?\b(\.json|\.lock)?`)
	messageFuncs := map[string]bool{"NewExitError": true, "NewExitErrorWithHint": true, "Errorf": true, "New": true, "warn": true, "act": true, "keep": true, "removeInstance": true, "validateIdentifier": true}
	files := 0
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		files++
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			var texts []ast.Expr
			switch n := n.(type) {
			case *ast.CallExpr:
				name := n.Fun
				if sel, ok := name.(*ast.SelectorExpr); ok {
					name = sel.Sel
				}
				if id, ok := name.(*ast.Ident); ok && messageFuncs[id.Name] {
					texts = n.Args
				}
			case *ast.KeyValueExpr:
				if key, ok := n.Key.(*ast.Ident); ok && (key.Name == "Error" || key.Name == "Summary" || key.Name == "Remediation") {
					texts = []ast.Expr{n.Value}
				}
			}
			for _, arg := range texts {
				ast.Inspect(arg, func(n ast.Node) bool {
					lit, ok := n.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						return true
					}
					text, _ := strconv.Unquote(lit.Value)
					for _, m := range word.FindAllStringSubmatch(text, -1) {
						if m[1] == "" && !strings.Contains(text, "--instance") {
							t.Errorf("%s: %q", set.Position(lit.Pos()), text)
						}
					}
					return true
				})
			}
			return true
		})
		return nil
	})
	if err != nil || files == 0 {
		t.Skip("the source files are not here")
	}
}

// Other programs have these commands under a name of their own. Their users have no
// dbbox, and help and messages must not send them to it.
func TestMessagesDoNotNameTheProgram(t *testing.T) {
	word := regexp.MustCompile("(?m)(?:^|[\\s'\"(])dbbox[.,;:)'\"]*(?:\\s|$)")
	files := 0
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		files++
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				// The name alone is that of a folder, or the default of Config.Command.
				if text, _ := strconv.Unquote(lit.Value); text != "dbbox" && word.MatchString(text) {
					t.Errorf("%s: %q", set.Position(lit.Pos()), word.FindString(text))
				}
			}
			return true
		})
		return nil
	})
	if err != nil || files == 0 {
		t.Skip("the source files are not here")
	}
}
