package httperr

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// codeStates are the last words a <subject>_<state> code may end with,
// optionally after not_ or already_ (email_not_verified,
// user_already_banned). A new code that needs a new state adds it here, so
// the vocabulary grows on purpose instead of by drift.
var codeStates = []string{
	"allowed", "banned", "busy", "configured", "conflict", "changed", "denied",
	"disabled", "enforced", "error", "exceeded", "exists", "expired", "failed",
	"found", "in_use", "initialized", "invalid", "linked", "mismatch",
	"protected", "reached", "required", "reserved", "revoked", "set",
	"too_large", "unavailable", "used", "verified", "weak",
}

// standaloneCodes name a whole class of failure with no subject; org_ marks
// the organization-scoped one, as in org_forbidden.
var standaloneCodes = map[string]bool{"forbidden": true, "unauthorized": true}

var codeShape = regexp.MustCompile(`^[a-z]+(_[a-z0-9]+)*$`)

// Every code follows one grammar, documented on the domain error sentinels:
// <subject>_<state>, invalid_<field> for a malformed request value, or
// [org_]last_<thing> for a change that would remove the last one.
func TestErrorCodesFollowOneGrammar(t *testing.T) {
	for code := range byCode {
		if !codeShape.MatchString(code) {
			t.Errorf("%q is not lower snake case", code)
			continue
		}
		if standaloneCodes[strings.TrimPrefix(code, "org_")] || followsCodeGrammar(code) {
			continue
		}
		t.Errorf("%q is neither <subject>_<state>, invalid_<field> nor last_<thing>; see codeStates", code)
	}
}

func followsCodeGrammar(code string) bool {
	// A state needs a subject: already_set and not_banned do not say what.
	for _, prefix := range []string{"already_", "not_", "no_", "cannot_"} {
		if strings.HasPrefix(code, prefix) {
			return false
		}
	}
	for _, prefix := range []string{"invalid_", "last_", "org_last_"} {
		if strings.HasPrefix(code, prefix) && len(code) > len(prefix) {
			return true
		}
	}
	for _, state := range codeStates {
		for _, modifier := range []string{"", "not_", "already_"} {
			suffix := "_" + modifier + state
			if strings.HasSuffix(code, suffix) && len(code) > len(suffix) {
				return true
			}
		}
	}
	return false
}

// The grammar check is only as good as its states: these are codes it must
// refuse, the kind the taxonomy replaced.
func TestErrorCodeGrammarRejectsTheOldShapes(t *testing.T) {
	for _, code := range []string{"already_set", "not_banned", "no_password", "wrong_password", "cannot_remove_last_owner", "missing_token"} {
		if followsCodeGrammar(code) {
			t.Errorf("%q passes the grammar", code)
		}
	}
}

// Every code is declared once, as a domain sentinel, and has a status. A
// code with no sentinel would have to be typed as a string somewhere; two
// sentinels for one code are errors.Is-equal yet look distinct to Go callers.
func TestEveryCodeIsOneSentinelWithAStatus(t *testing.T) {
	sentinels := domainSentinels(t)
	if len(sentinels) == 0 {
		t.Fatal("found no sentinels in domain/errors.go; the parse is broken")
	}
	names := map[string][]string{}
	for name, code := range sentinels {
		names[code] = append(names[code], name)
	}
	for code, declared := range names {
		if len(declared) > 1 {
			t.Errorf("%q is declared by %d sentinels: %v", code, len(declared), declared)
		}
		if _, ok := byCode[code]; !ok {
			t.Errorf("%s (%q) has no entry in byCode, so it would answer 500", declared[0], code)
		}
	}
	for code := range byCode {
		if len(names[code]) == 0 {
			t.Errorf("byCode[%q] has no domain sentinel", code)
		}
	}
}

// Only domain/errors.go calls NewError. Everything else uses a sentinel or
// its WithMessage, so no code is ever typed as a string; httperr's writer
// takes an *AuthError, so a response cannot carry one either.
func TestNewErrorIsCalledOnlyInDomainErrors(t *testing.T) {
	for _, file := range libraryFiles(t) {
		ast.Inspect(file.ast, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			name := ""
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				name = fn.Name
			case *ast.SelectorExpr:
				name = fn.Sel.Name
			}
			if name == "NewError" && file.rel != filepath.Join("domain", "errors.go") {
				t.Errorf("%s calls NewError; use a domain sentinel or its WithMessage", file.rel)
			}
			return true
		})
	}
}

// A sentinel nothing returns is a dead promise to clients and a wrong row in
// the docs' error table.
func TestEverySentinelIsReturnedSomewhere(t *testing.T) {
	used := map[string]bool{}
	for _, file := range libraryFiles(t) {
		if file.rel == filepath.Join("domain", "errors.go") {
			continue
		}
		ast.Inspect(file.ast, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				used[n.Sel.Name] = true
			case *ast.Ident:
				used[n.Name] = true
			}
			return true
		})
	}
	for name, code := range domainSentinels(t) {
		if !used[name] {
			t.Errorf("domain.%s (%q) is never used by library code", name, code)
		}
	}
}

type libraryFile struct {
	rel string
	ast *ast.File
}

// libraryFiles parses the module's non-test Go files.
func libraryFiles(t *testing.T) []libraryFile {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not determine test file path")
	}
	root := filepath.Join(filepath.Dir(thisFile), "..", "..")
	var files []libraryFile
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "PLANS", ".git", "node_modules", "testdata", ".test-results":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, perr := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if perr != nil {
			return perr
		}
		rel, _ := filepath.Rel(root, path)
		files = append(files, libraryFile{rel: rel, ast: file})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// domainSentinels maps each package-level ErrX = NewError("code", ...) in
// domain/errors.go to its code.
func domainSentinels(t *testing.T) map[string]string {
	t.Helper()
	sentinels := map[string]string{}
	for _, file := range libraryFiles(t) {
		if file.rel != filepath.Join("domain", "errors.go") {
			continue
		}
		for _, decl := range file.ast.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, value := range vs.Values {
					call, ok := value.(*ast.CallExpr)
					if !ok || len(call.Args) == 0 {
						continue
					}
					if fn, ok := call.Fun.(*ast.Ident); ok && fn.Name == "NewError" {
						if code, ok := stringLit(call.Args[0]); ok {
							sentinels[vs.Names[i].Name] = code
						}
					}
				}
			}
		}
	}
	return sentinels
}

func stringLit(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	return s, err == nil
}

// Expired and used are final, so every flow answers them with 410; a missing
// or wrong code is a 400 the caller can fix. Organization invites used to
// answer an expired link with 400 and set-password a used code with 400.
func TestOneTimeCredentialStatesShareStatuses(t *testing.T) {
	for code, want := range map[string]int{
		"code_required": http.StatusBadRequest, "code_invalid": http.StatusBadRequest,
		"code_expired": http.StatusGone, "code_used": http.StatusGone,
		"invite_expired": http.StatusGone, "org_invite_expired": http.StatusGone, "invite_used": http.StatusGone,
	} {
		if got := StatusFor(code); got != want {
			t.Errorf("%s answers %d, want %d", code, got, want)
		}
	}
}
