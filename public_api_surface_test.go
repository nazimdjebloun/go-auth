package goauth

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

var updatePublicAPI = flag.Bool("update-public-api", false, "rewrite testdata/public_api.golden from the current packages")

const publicAPIGolden = "testdata/public_api.golden"

// Every exported name in a public package is a compatibility promise. This
// test pins the set, so a new export fails here until it is accepted on
// purpose with go test . -run PublicAPISurface -update-public-api and the
// golden diff is reviewed. It lists top-level names, methods of exported
// types and interface methods; it does not pin signatures or struct fields.
func TestPublicAPISurface(t *testing.T) {
	got := publicAPISurface(t)
	if *updatePublicAPI {
		if err := os.WriteFile(publicAPIGolden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(publicAPIGolden)
	if err != nil {
		t.Fatalf("%v; create it with go test . -run PublicAPISurface -update-public-api", err)
	}
	if strings.ReplaceAll(string(want), "\r\n", "\n") == got {
		return
	}
	wantSet := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(strings.ReplaceAll(string(want), "\r\n", "\n")), "\n") {
		wantSet[line] = true
	}
	var added, removed []string
	gotSet := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
		gotSet[line] = true
		if !wantSet[line] {
			added = append(added, line)
		}
	}
	for line := range wantSet {
		if !gotSet[line] {
			removed = append(removed, line)
		}
	}
	sort.Strings(removed)
	t.Fatalf("the public API changed. Unexport what applications should not depend on; if the change is intended, run go test . -run PublicAPISurface -update-public-api and review the diff.\nadded:\n  %s\nremoved:\n  %s",
		strings.Join(added, "\n  "), strings.Join(removed, "\n  "))
}

// publicAPISurface lists "<package dir>: <Name>" for every exported
// identifier of every non-internal package in the module.
func publicAPISurface(t *testing.T) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		name := d.Name()
		if path != "." && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata" || name == "internal" || name == "cmd" || name == "tools" || name == "node_modules" || name == "docs") {
			return filepath.SkipDir
		}
		pkg, err := packageSurface(path)
		if err != nil {
			return err
		}
		lines = append(lines, pkg...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n"
}

func packageSurface(dir string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	label := filepath.ToSlash(dir)
	if label == "." {
		label = "goauth"
	}
	fset := token.NewFileSet()
	seen := map[string]bool{}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.PackageClauseOnly|parser.ParseComments)
		if err != nil {
			return nil, err
		}
		if file.Name.Name == "main" || strings.HasSuffix(file.Name.Name, "_test") {
			return nil, nil
		}
		file, err = parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil, err
		}
		add := func(name string) { seen[fmt.Sprintf("%s: %s", label, name)] = true }
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				if d.Recv == nil {
					add(d.Name.Name)
					continue
				}
				if recv := receiverName(d.Recv.List[0].Type); ast.IsExported(recv) {
					add(recv + "." + d.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if !s.Name.IsExported() {
							continue
						}
						add(s.Name.Name)
						if it, ok := s.Type.(*ast.InterfaceType); ok {
							for _, m := range it.Methods.List {
								for _, n := range m.Names {
									if n.IsExported() {
										add(s.Name.Name + "." + n.Name)
									}
								}
							}
						}
					case *ast.ValueSpec:
						for _, n := range s.Names {
							if n.IsExported() {
								add(n.Name)
							}
						}
					}
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for line := range seen {
		out = append(out, line)
	}
	return out, nil
}

func receiverName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return receiverName(e.X)
	case *ast.IndexExpr:
		return receiverName(e.X)
	case *ast.IndexListExpr:
		return receiverName(e.X)
	case *ast.Ident:
		return e.Name
	}
	return ""
}
