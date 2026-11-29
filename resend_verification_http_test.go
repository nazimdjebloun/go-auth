package goauth

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
)

// POST /auth/verify-email/resend resends by address when the body names an
// email, and to the signed-in account otherwise.
func TestResendVerificationServesBothCallers(t *testing.T) {
	// The route allows 3 requests a minute; this test sends more.
	f := newAppHTTPFixture(t, false, false, WithRateLimit(RateLimitConfig{Disabled: true}))
	now := time.Now().UTC()
	user := &domain.User{ID: uuid.NewString(), Email: "unverified@example.com", Role: domain.RoleUser, CreatedAt: now, UpdatedAt: now}
	if err := f.users.Create(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	session, err := f.a.Trusted().Session.Create(t.Context(), api.CreateSessionInput{UserID: user.ID})
	if err != nil {
		t.Fatal(err)
	}
	decode := func(t *testing.T, w interface{ Bytes() []byte }) map[string]any {
		t.Helper()
		var body map[string]any
		if err := json.Unmarshal(w.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}

	t.Run("signed in, no body", func(t *testing.T) {
		body := decode(t, f.request(t, "POST", "/auth/verify-email/resend", "", session.SessionToken, http.StatusOK).Body)
		if _, ok := body["codeSent"]; !ok {
			t.Fatalf("account reply expected: %v", body)
		}
	})
	t.Run("signed in, empty object", func(t *testing.T) {
		body := decode(t, f.request(t, "POST", "/auth/verify-email/resend", "{}", session.SessionToken, http.StatusOK).Body)
		if _, ok := body["codeSent"]; !ok {
			t.Fatalf("account reply expected: %v", body)
		}
	})
	t.Run("by address, signed in or not", func(t *testing.T) {
		for _, token := range []string{"", session.SessionToken} {
			body := decode(t, f.request(t, "POST", "/auth/verify-email/resend", `{"email":"unverified@example.com"}`, token, http.StatusOK).Body)
			if _, ok := body["codeSent"]; ok || body["message"] != "If an account exists, a verification email will be sent" {
				t.Fatalf("generic reply expected: %v", body)
			}
		}
	})
	t.Run("no email and not signed in", func(t *testing.T) {
		if body := decode(t, f.request(t, "POST", "/auth/verify-email/resend", "", "", http.StatusUnauthorized).Body); body["error"] != "unauthorized" {
			t.Fatalf("%v", body)
		}
	})
	t.Run("unknown field", func(t *testing.T) {
		if body := decode(t, f.request(t, "POST", "/auth/verify-email/resend", `{"mail":"x@example.com"}`, "", http.StatusBadRequest).Body); body["error"] != "invalid_json" || body["message"] != `Unknown field "mail"` {
			t.Fatalf("%v", body)
		}
	})
	t.Run("old route is gone", func(t *testing.T) {
		f.request(t, "POST", "/auth/resend-verification", "", session.SessionToken, http.StatusNotFound)
	})
}
