package goauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

// Responses whose code or status changed with the error taxonomy. Each was
// either a 200 carrying an error, a code that named the wrong thing, or a
// different code for the same failure in another flow.
func TestErrorTaxonomyAtTheHTTPBoundary(t *testing.T) {
	f := newAppHTTPFixture(t, false, false, WithOrganizations(OrganizationConfig{Enabled: true}))
	code := func(t *testing.T, w *httptest.ResponseRecorder) string {
		t.Helper()
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: %v", w.Body.String(), err)
		}
		c, _ := body["error"].(string)
		return c
	}
	cases := []struct {
		name, path, body string
		session          bool
		status           int
		code             string
	}{
		// Was 200 {"error":"challenge_not_found"}: a client checking for an
		// error field saw a failure, one checking the status saw a success.
		{"two-factor resend without a usable challenge", "/auth/2fa/resend", `{"challengeId":"` + uuid.NewString() + `"}`, false, http.StatusBadRequest, "challenge_invalid"},
		// Was invalid_refresh, beside invalid_refresh_token.
		{"refresh without a refresh cookie", "/auth/refresh", ``, false, http.StatusUnauthorized, "refresh_token_required"},
		// Was missing_token here and invalid_code on the org invite route.
		{"invite lookup without a code", "/auth/invite/lookup", `{"code":""}`, false, http.StatusBadRequest, "code_required"},
		{"org invite accept without a code", "/auth/orgs/invites/accept", `{"code":""}`, true, http.StatusBadRequest, "code_required"},
		// Was two_factor_password_required, which also covered a missing password.
		{"two-factor settings on an account without a password", "/auth/2fa/enable", `{"password":"anything"}`, true, http.StatusBadRequest, "password_not_set"},
		// Was a 200 that the service returned as the email_not_found error.
		{"public verification resend", "/auth/verify-email/resend", `{"email":"nobody@example.com"}`, false, http.StatusOK, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := ""
			if tc.session {
				token = f.token
			}
			w := f.request(t, http.MethodPost, tc.path, tc.body, token, tc.status)
			if got := code(t, w); got != tc.code {
				t.Fatalf("error %q, want %q: %s", got, tc.code, w.Body.String())
			}
		})
	}
}
