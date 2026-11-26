package goauth

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/api"
)

// A browser client that keeps its bootstrap CSRF token after signing in sends
// a stale header on its next write. The rejection must explain the rotation
// and the recovery, and the token from the sign-in response must work.
func TestCSRFStaleTokenAfterSignInExplainsRecovery(t *testing.T) {
	b := newRefreshBrowser(t)
	email := uuid.NewString() + "@example.com"
	if _, err := b.f.a.Services().Auth.Register(t.Context(), api.RegisterInput{Email: email, Name: "Stale", Password: "Passw0rd!"}); err != nil {
		t.Fatal(err)
	}
	b.expect(b.do("POST", "/auth/logout", nil), http.StatusOK)
	bootstrap := b.expect(b.do("GET", "/auth/csrf-token", nil), http.StatusOK).body["token"].(string)
	b.expect(b.do("POST", "/auth/login", map[string]string{"email": email, "password": "Passw0rd!"}), http.StatusOK)
	rotated := b.csrf
	if rotated == bootstrap {
		t.Fatal("sign-in kept the bootstrap token")
	}

	b.csrf = bootstrap
	stale := b.expect(b.do("PUT", "/auth/name", map[string]string{"name": "Renamed"}), http.StatusForbidden)
	message, _ := stale.body["message"].(string)
	if stale.body["error"] != "csrf_token_mismatch" || !strings.Contains(message, "rotates on sign-in") || !strings.Contains(message, "GET /auth/csrf-token") {
		t.Fatalf("stale token rejection: %v", stale.body)
	}

	b.csrf = rotated
	b.expect(b.do("PUT", "/auth/name", map[string]string{"name": "Renamed"}), http.StatusOK)
}
