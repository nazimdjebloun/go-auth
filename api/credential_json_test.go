package api

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/domain"
)

// credentialField names fields that hold a raw credential or a value that
// proves possession of one.
var credentialField = regexp.MustCompile(`(Token|Secret|Password|State)$`)

// Every result and value type keeps credentials out of JSON, so a custom
// transport that encodes a result cannot leak a session or binding token.
// Input types are exempt: their JSON tags decode request bodies.
func TestResultTypesKeepCredentialsOutOfJSON(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			spec, ok := n.(*ast.TypeSpec)
			if !ok || strings.HasSuffix(spec.Name.Name, "Input") {
				return true
			}
			st, ok := spec.Type.(*ast.StructType)
			if !ok {
				return true
			}
			for _, field := range st.Fields.List {
				if ident, ok := field.Type.(*ast.Ident); !ok || ident.Name != "string" {
					continue
				}
				for _, fieldName := range field.Names {
					if !fieldName.IsExported() || !credentialField.MatchString(fieldName.Name) {
						continue
					}
					checked++
					tag := ""
					if field.Tag != nil {
						tag = reflect.StructTag(strings.Trim(field.Tag.Value, "`")).Get("json")
					}
					if tag != "-" {
						t.Errorf("%s: %s.%s holds a credential but has json tag %q, want \"-\"", fset.Position(field.Pos()), spec.Name.Name, fieldName.Name, tag)
					}
				}
			}
			return true
		})
	}
	if checked == 0 {
		t.Fatal("no credential fields found; the scan is broken")
	}
}

func TestResultJSONOmitsCredentialsAndZeroTimes(t *testing.T) {
	const sentinel = "raw-credential-value"
	// Session is left nil: domain.Session's own zero times are not these
	// result types' fields.
	var session *domain.Session
	for name, value := range map[string]any{
		"LoginResult":                      LoginResult{Session: session, SessionToken: sentinel, RefreshToken: sentinel},
		"RegisterResult":                   RegisterResult{Session: session, SessionToken: sentinel, RefreshToken: sentinel},
		"CompleteInviteRegistrationResult": CompleteInviteRegistrationResult{Session: session, SessionToken: sentinel, RefreshToken: sentinel},
		"OAuthCallbackResult":              OAuthCallbackResult{SessionID: "session", SessionToken: sentinel, RefreshToken: sentinel},
		"SessionResult":                    SessionResult{Session: session, SessionToken: sentinel, RefreshToken: sentinel},
		"VerifyTwoFactorResult":            VerifyTwoFactorResult{Session: session, SessionToken: sentinel, RefreshToken: sentinel},
		"ChallengeResult":                  ChallengeResult{ID: "challenge", ExpiresAt: time.Now(), BindingToken: sentinel},
		"OAuthInitiation":                  OAuthInitiation{URL: "https://provider.example/authorize", State: sentinel},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), sentinel) {
				t.Fatalf("JSON exposes a credential: %s", data)
			}
			if strings.Contains(string(data), "0001-01-01") {
				t.Fatalf("JSON includes a zero time: %s", data)
			}
			var fields map[string]any
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			for key := range fields {
				if key[:1] != strings.ToLower(key[:1]) {
					t.Fatalf("field %q is not camelCase: %s", key, data)
				}
			}
		})
	}
}
