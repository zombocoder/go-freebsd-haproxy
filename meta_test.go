package haproxy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func libraryFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	matches, _ := filepath.Glob("*.go")
	for _, m := range matches {
		if strings.HasSuffix(m, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, m, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		files[m] = f
	}
	return files
}

// TestExecOnlyInBinary: only binary.go runs programs, and nothing uses
// cgo or a shell.
func TestExecOnlyInBinary(t *testing.T) {
	for name, f := range libraryFiles(t) {
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if p == "C" {
				t.Errorf("%s uses cgo", name)
			}
			if p == "os/exec" && name != "binary.go" {
				t.Errorf("%s imports os/exec", name)
			}
		}
	}
	src, _ := os.ReadFile("binary.go")
	for _, sh := range []string{`"/bin/sh"`, `Command("sh"`, `CommandContext(ctx, "sh"`} {
		if strings.Contains(string(src), sh) {
			t.Errorf("binary.go mentions %s", sh)
		}
	}
}

func TestAllExportedHaveDocs(t *testing.T) {
	for name, f := range libraryFiles(t) {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Name.IsExported() && d.Doc == nil && d.Name.Name != "Error" && d.Name.Name != "String" {
					t.Errorf("%s: func %s has no doc comment", name, d.Name.Name)
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() && d.Doc == nil && s.Doc == nil {
							t.Errorf("%s: type %s has no doc comment", name, s.Name.Name)
						}
					case *ast.ValueSpec:
						for _, n := range s.Names {
							if n.IsExported() && d.Doc == nil && s.Doc == nil && s.Comment == nil {
								t.Errorf("%s: %s has no doc comment", name, n.Name)
							}
						}
					}
				}
			}
		}
	}
}
