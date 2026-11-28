package domain

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

var updateJSONContract = flag.Bool("update", false, "rewrite testdata/json_fields.golden from the current types")

const jsonContractGolden = "testdata/json_fields.golden"

// Domain types are both storage records and response bodies, so every field
// encoding/json emits reaches clients. This test pins that set: a field added
// for storage fails here until it is either tagged json:"-" or deliberately
// accepted into the golden file with go test ./domain -run JSONContract -update.
func TestJSONContract(t *testing.T) {
	got := jsonContract(t)
	if *updateJSONContract {
		if err := os.MkdirAll(filepath.Dir(jsonContractGolden), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(jsonContractGolden, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(jsonContractGolden)
	if err != nil {
		t.Fatalf("%v; create it with go test ./domain -run JSONContract -update", err)
	}
	if strings.ReplaceAll(string(want), "\r\n", "\n") != got {
		t.Fatalf("domain JSON fields changed. Tag storage-only fields json:\"-\"; if the change is meant to be public, run go test ./domain -run JSONContract -update and review the diff.\n\ngot:\n%s", got)
	}
}

// jsonContract lists, for each exported struct type, the JSON keys
// encoding/json emits for it: tagged names, untagged exported fields under
// their Go name, and the keys of embedded same-package structs.
func jsonContract(t *testing.T) string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	structs := map[string]*ast.StructType{}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if spec, ok := n.(*ast.TypeSpec); ok && spec.Name.IsExported() {
				if st, ok := spec.Type.(*ast.StructType); ok {
					structs[spec.Name.Name] = st
				}
			}
			return true
		})
	}
	var keys func(st *ast.StructType) []string
	keys = func(st *ast.StructType) []string {
		var out []string
		for _, field := range st.Fields.List {
			tag := ""
			if field.Tag != nil {
				tag = reflect.StructTag(strings.Trim(field.Tag.Value, "`")).Get("json")
			}
			if tag == "-" {
				continue
			}
			name, _, _ := strings.Cut(tag, ",")
			if len(field.Names) == 0 {
				typ := field.Type
				if star, ok := typ.(*ast.StarExpr); ok {
					typ = star.X
				}
				ident, ok := typ.(*ast.Ident)
				if !ok {
					t.Fatalf("%s: embedded %T is not supported by the contract scan", fset.Position(field.Pos()), typ)
				}
				if name == "" {
					embedded, ok := structs[ident.Name]
					if !ok {
						t.Fatalf("%s: embedded %s is not a struct in this package", fset.Position(field.Pos()), ident.Name)
					}
					out = append(out, keys(embedded)...)
					continue
				}
				out = append(out, name)
				continue
			}
			for _, fieldName := range field.Names {
				if !fieldName.IsExported() {
					continue
				}
				if name == "" {
					out = append(out, fieldName.Name)
				} else {
					out = append(out, name)
				}
			}
		}
		return out
	}
	names := make([]string, 0, len(structs))
	for name := range structs {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		fields := keys(structs[name])
		sort.Strings(fields)
		fmt.Fprintf(&b, "%s: %s\n", name, strings.Join(fields, " "))
	}
	return b.String()
}
