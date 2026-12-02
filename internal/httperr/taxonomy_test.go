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

// Some responses are written without domain.NewError: middleware writes the
// envelope through Write, and a few handlers build it as a map. Those codes
// need a status entry too, so clients and the docs see one list.
func TestEveryEnvelopeCodeHasAStatus(t *testing.T) {
	codes, _ := scanSourceCodes(t)
	if len(codes) == 0 {
		t.Fatal("found no envelope codes; the scan is broken")
	}
	for code, where := range codes {
		if _, ok := byCode[code]; !ok {
			t.Errorf("%s writes %q, which has no entry in byCode", where, code)
		}
	}
}

// A code in byCode that nothing returns is a dead promise to clients and a
// wrong row in the docs' error table.
func TestEveryStatusEntryIsReturnedSomewhere(t *testing.T) {
	_, literals := scanSourceCodes(t)
	for code := range byCode {
		if !literals[code] {
			t.Errorf("byCode[%q] is never returned by library code", code)
		}
	}
}

// scanSourceCodes parses the library's non-test Go files. It returns the
// codes passed to Write or to a replace(status, code, message) helper, or set
// as the "error" value of a map literal, with where each was found; and every
// string literal outside this package, to tell which codes are in use.
func scanSourceCodes(t *testing.T) (envelope map[string]string, literals map[string]bool) {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not determine test file path")
	}
	here := filepath.Dir(thisFile)
	root := filepath.Join(here, "..", "..")
	envelope, literals = map[string]string{}, map[string]bool{}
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
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || filepath.Dir(path) == here {
			return nil
		}
		fset := token.NewFileSet()
		file, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return perr
		}
		rel, _ := filepath.Rel(root, path)
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				if s, ok := stringLit(n); ok {
					literals[s] = true
				}
			case *ast.CallExpr:
				name := ""
				switch fn := n.Fun.(type) {
				case *ast.Ident:
					name = fn.Name
				case *ast.SelectorExpr:
					name = fn.Sel.Name
				}
				arg := -1
				switch name {
				case "Write":
					arg = 2 // Write(w, status, code, message, logger)
				case "replace":
					arg = 1 // replace(status, code, message)
				}
				if arg >= 0 && len(n.Args) > arg {
					if s, ok := stringLit(n.Args[arg]); ok {
						envelope[s] = rel
					}
				}
			case *ast.KeyValueExpr:
				if key, ok := stringLit(n.Key); ok && key == "error" {
					if s, ok := stringLit(n.Value); ok {
						envelope[s] = rel
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return envelope, literals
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
