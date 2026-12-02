package goauth

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/nazimdjebloun/go-auth/provider/google"
)

// A sign-in method turned off in configuration keeps its route mounted and
// answers like every other disabled feature: 503 with a *_disabled code.
func TestDisabledSignInMethodAnswers503OverHTTP(t *testing.T) {
	f := newAppHTTPFixture(t, false, false,
		WithAuthentication(AuthenticationConfig{OAuth: true}),
		WithRegistration(RegistrationConfig{}),
		WithProvider(google.New(google.Config{ClientID: "test", ClientSecret: "test", RedirectURL: "https://example.com/auth/oauth/google/callback"})),
	)
	w := f.request(t, "POST", "/auth/login", `{"email":"a@example.com","password":"Passw0rd!"}`, "", http.StatusServiceUnavailable)
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["error"] != "sign_in_method_disabled" {
		t.Fatalf("%s", w.Body.String())
	}
}
