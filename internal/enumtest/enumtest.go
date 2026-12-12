// Package enumtest checks that a string type's Enum method lists exactly the
// constants its package declares for it.
package enumtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"testing"
)

// Declared returns, by type name, the values of the typed string constants
// declared in the package in dir, in declaration order.
func Declared(t *testing.T, dir string) map[string][]string {
	t.Helper()
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, nil, 0) //nolint:staticcheck // ParseDir is enough to read constants.
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, pkg := range pkgs {
		for name, file := range pkg.Files {
			if len(name) > 8 && name[len(name)-8:] == "_test.go" {
				continue
			}
			for _, decl := range file.Decls {
				gen, ok := decl.(*ast.GenDecl)
				if !ok || gen.Tok != token.CONST {
					continue
				}
				for _, spec := range gen.Specs {
					value := spec.(*ast.ValueSpec)
					ident, ok := value.Type.(*ast.Ident)
					if !ok {
						continue
					}
					for _, v := range value.Values {
						lit, ok := v.(*ast.BasicLit)
						if !ok || lit.Kind != token.STRING {
							continue
						}
						s, err := strconv.Unquote(lit.Value)
						if err != nil {
							t.Fatal(err)
						}
						out[ident.Name] = append(out[ident.Name], s)
					}
				}
			}
		}
	}
	return out
}

// Check fails unless enum lists the declared constants of typeName.
func Check(t *testing.T, declared map[string][]string, typeName string, enum []string) {
	t.Helper()
	want := slices.Clone(declared[typeName])
	got := slices.Clone(enum)
	slices.Sort(want)
	slices.Sort(got)
	if len(want) == 0 || !slices.Equal(want, got) {
		t.Errorf("%s.Enum() = %v, but the package declares %v", typeName, enum, declared[typeName])
	}
}
