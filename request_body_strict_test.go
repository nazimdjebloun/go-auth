package goauth

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
)

// Every JSON route rejects fields it does not declare, naming the field, so a
// typo cannot be silently ignored on one route and rejected on another.
func TestRequestBodiesRejectUnknownFields(t *testing.T) {
	b := newRefreshBrowser(t)
	cases := []struct {
		name, method, path string
		body               map[string]any
		want               string
	}{
		{"change name", "PUT", "/auth/name", map[string]any{"name": "N", "nickname": "n"}, `Unknown field "nickname"`},
		{"wrong type", "PUT", "/auth/name", map[string]any{"name": 7}, `Field "name" must be a string`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := b.expect(b.do(tc.method, tc.path, tc.body), http.StatusBadRequest)
			if r.body["error"] != "invalid_json" || r.body["message"] != tc.want {
				t.Fatalf("body=%v", r.body)
			}
		})
	}

	b.expect(b.do("POST", "/auth/logout", nil), http.StatusOK)
	email := uuid.NewString() + "@example.com"
	register := map[string]any{"email": email, "name": "Strict", "password": "Passw0rd!"}
	register["username"] = "strict"
	r := b.expect(b.do("POST", "/auth/register", register), http.StatusBadRequest)
	if r.body["error"] != "invalid_json" || r.body["message"] != `Unknown field "username"` {
		t.Fatalf("register body=%v", r.body)
	}
	if b.sessionCount() != 0 {
		t.Fatal("rejected registration signed in")
	}
	delete(register, "username")
	b.expect(b.do("POST", "/auth/register", register), http.StatusCreated)

	b.expect(b.do("POST", "/auth/logout", nil), http.StatusOK)
	r = b.expect(b.do("POST", "/auth/login", map[string]any{"email": email, "pasword": "Passw0rd!"}), http.StatusBadRequest)
	if r.body["message"] != `Unknown field "pasword"` {
		t.Fatalf("login body=%v", r.body)
	}
	b.expect(b.do("POST", "/auth/login", map[string]any{"email": email, "password": "Passw0rd!"}), http.StatusOK)
}
