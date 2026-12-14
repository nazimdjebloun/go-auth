package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// version writes the go-auth release the document describes.
func (g *generator) version() string {
	var b strings.Builder
	b.WriteString(header)
	b.WriteString("/** The go-auth release these files were generated from. */\n")
	fmt.Fprintf(&b, "export const GO_AUTH_VERSION = %q;\n", g.doc.Info.Version)
	return b.String()
}

// errorCodes writes the codes of the Error schema's error property.
func (g *generator) errorCodes() string {
	s := g.doc.Components.Schemas["Error"]
	if s == nil || s.Properties["error"] == nil || len(s.Properties["error"].Enum) == 0 {
		must(fmt.Errorf("the document's Error schema lists no error codes"))
	}
	codes := append([]string(nil), s.Properties["error"].Enum...)
	sort.Strings(codes)
	var b strings.Builder
	b.WriteString(header)
	b.WriteString("/** Every error code the go-auth server can return in `{\"error\": code}`. */\n")
	b.WriteString("export type KnownErrorCode =\n")
	for i, c := range codes {
		end := ""
		if i == len(codes)-1 {
			end = ";"
		}
		fmt.Fprintf(&b, "  | %s%s\n", strconv.Quote(c), end)
	}
	return b.String()
}

// The rest reads the Go source: facts the OpenAPI document does not hold.

func parseFile(path string) *ast.File {
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	must(err)
	return f
}

func parseDir(dir string) []*ast.File {
	entries, err := os.ReadDir(dir)
	must(err)
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		files = append(files, parseFile(filepath.Join(dir, name)))
	}
	return files
}

var statusByName = map[string]int{
	"StatusBadRequest": 400, "StatusUnauthorized": 401, "StatusForbidden": 403,
	"StatusNotFound": 404, "StatusMethodNotAllowed": 405, "StatusConflict": 409,
	"StatusGone": 410, "StatusPreconditionFailed": 412, "StatusRequestEntityTooLarge": 413,
	"StatusUnsupportedMediaType": 415, "StatusUnprocessableEntity": 422,
	"StatusPreconditionRequired": 428, "StatusTooManyRequests": 429,
	"StatusInternalServerError": 500, "StatusBadGateway": 502,
	"StatusServiceUnavailable": 503, "StatusGatewayTimeout": 504,
}

// errorStatus writes the HTTP status of every error code, read from
// internal/httperr's byCode map. Tests use it to check the SDK's error
// classification.
func (g *generator) errorStatus() string {
	statuses := map[string]int{}
	f := parseFile(filepath.Join(g.src, "internal", "httperr", "httperr.go"))
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "byCode" || len(vs.Values) != 1 {
			return true
		}
		for _, elt := range vs.Values[0].(*ast.CompositeLit).Elts {
			kv := elt.(*ast.KeyValueExpr)
			code, err := strconv.Unquote(kv.Key.(*ast.BasicLit).Value)
			must(err)
			sel := kv.Value.(*ast.SelectorExpr)
			status, ok := statusByName[sel.Sel.Name]
			if !ok {
				must(fmt.Errorf("httperr: unknown status constant %s", sel.Sel.Name))
			}
			statuses[code] = status
		}
		return false
	})
	if len(statuses) == 0 {
		must(fmt.Errorf("httperr: byCode map not found"))
	}
	var b strings.Builder
	b.WriteString(header)
	b.WriteString("/** HTTP status for every error code (internal/httperr). Test-only. */\n")
	b.WriteString("export const ERROR_STATUS: Record<string, number> = {\n")
	for _, code := range sortedKeys(statuses) {
		fmt.Fprintf(&b, "  %s: %d,\n", code, statuses[code])
	}
	b.WriteString("};\n")
	return b.String()
}

// configNames lists the exported names of the root go-auth package: types,
// functions, and Type.Field for struct fields. The SDK's disabled-feature
// messages name config fields; a test checks those names still exist.
func (g *generator) configNames() string {
	names := map[string]bool{}
	for _, f := range parseDir(g.src) {
		for _, d := range f.Decls {
			switch t := d.(type) {
			case *ast.FuncDecl:
				if t.Recv == nil && t.Name.IsExported() {
					names[t.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, s := range t.Specs {
					ts, ok := s.(*ast.TypeSpec)
					if !ok || !ts.Name.IsExported() {
						continue
					}
					names[ts.Name.Name] = true
					st, ok := ts.Type.(*ast.StructType)
					if !ok {
						continue
					}
					for _, field := range st.Fields.List {
						for _, n := range field.Names {
							if n.IsExported() {
								names[ts.Name.Name+"."+n.Name] = true
							}
						}
					}
				}
			}
		}
	}
	var b strings.Builder
	b.WriteString(header)
	b.WriteString("/** Exported names of the root go-auth package (types, functions, Type.Field). Test-only. */\n")
	b.WriteString("export const GO_CONFIG_NAMES: ReadonlySet<string> = new Set([\n")
	for _, n := range sortedKeys(names) {
		fmt.Fprintf(&b, "  %q,\n", n)
	}
	b.WriteString("]);\n")
	return b.String()
}

// libraryPermissions reads go-auth's built-in permission keys from
// internal/permissioncatalog, where each one is declared as app("key", ...)
// or org("key", ...). The document names only the keys a route checks.
func (g *generator) libraryPermissions() string {
	f := parseFile(filepath.Join(g.src, "internal", "permissioncatalog", "builtins.go"))
	keys := map[string][]string{}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		fn, ok := call.Fun.(*ast.Ident)
		if !ok || (fn.Name != "app" && fn.Name != "org") {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			must(fmt.Errorf("internal/permissioncatalog: %s(...) needs a string literal key", fn.Name))
		}
		key, err := strconv.Unquote(lit.Value)
		must(err)
		keys[fn.Name] = append(keys[fn.Name], key)
		return true
	})
	if len(keys["app"]) == 0 || len(keys["org"]) == 0 {
		must(fmt.Errorf("internal/permissioncatalog: no app(...) or org(...) built-ins found"))
	}
	var b strings.Builder
	b.WriteString(header)
	writeUnion := func(doc, name string, values []string) {
		sort.Strings(values)
		fmt.Fprintf(&b, "/** %s */\nexport type %s =\n", doc, name)
		for i, v := range values {
			end := ""
			if i == len(values)-1 {
				end = ";"
			}
			fmt.Fprintf(&b, "  | %q%s\n", v, end)
		}
	}
	writeUnion("go-auth's built-in app permission keys (internal/permissioncatalog).", "AppLibraryPermissionKey", keys["app"])
	b.WriteString("\n")
	writeUnion("go-auth's built-in org permission keys (internal/permissioncatalog).", "OrgLibraryPermissionKey", keys["org"])
	return b.String()
}
