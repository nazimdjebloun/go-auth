package goauth

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// logMethods are the slog calls whose arguments reach the application log.
var logMethods = map[string]bool{
	"Debug": true, "Info": true, "Warn": true, "Error": true,
	"DebugContext": true, "InfoContext": true, "WarnContext": true, "ErrorContext": true,
	"Log": true, "LogAttrs": true,
}

// No library log line carries an email address. Application logs are often
// shipped to third parties and kept loosely, and every line already names
// the user, invite or session by ID. The development log mailer is exempt:
// printing the whole message is its job, and NewConfig refuses it outside
// development.
func TestLogsNeverCarryEmailAddresses(t *testing.T) {
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "PLANS", ".git", "node_modules", "testdata", ".test-results", "docs":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || isDevLogMailerSend(path, fn) {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || !logMethods[sel.Sel.Name] {
					return true
				}
				for _, arg := range call.Args {
					if what := emailIn(arg); what != "" {
						t.Errorf("%s: %s logs %s; log the user, invite or session ID instead", path, fn.Name.Name, what)
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// emailIn reports how an argument would put an email in the log: an
// "email" or "to" attribute key, or any .Email field.
func emailIn(arg ast.Expr) string {
	found := ""
	ast.Inspect(arg, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.BasicLit:
			if n.Kind != token.STRING {
				return true
			}
			key, err := strconv.Unquote(n.Value)
			if err == nil && (key == "email" || key == "to" || strings.HasSuffix(key, "_email")) {
				found = "the attribute " + n.Value
			}
		case *ast.SelectorExpr:
			if n.Sel.Name == "Email" {
				found = "a .Email field"
			}
		}
		return found == ""
	})
	return found
}

func isDevLogMailerSend(path string, fn *ast.FuncDecl) bool {
	if filepath.ToSlash(path) != "mailer/mailer.go" || fn.Name.Name != "Send" || fn.Recv == nil || len(fn.Recv.List) != 1 {
		return false
	}
	star, ok := fn.Recv.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	ident, ok := star.X.(*ast.Ident)
	return ok && ident.Name == "Log"
}
