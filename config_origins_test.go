package goauth

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// originRequest sends method to /auth/login on the mounted routes with the
// given Origin, as a browser on that origin would: a POST first fetches a CSRF
// token and sends it back with its cookies, so it reaches the Origin check.
func originRequest(t *testing.T, a *Auth, method, origin string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	if err := a.Mount(mux); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, "https://api.example.com/auth/login", strings.NewReader(`{"email":"nobody@example.com","password":"Wrong-password-1"}`))
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	switch method {
	case http.MethodOptions:
		r.Header.Set("Access-Control-Request-Method", http.MethodPost)
	case http.MethodPost:
		bootstrap := httptest.NewRecorder()
		mux.ServeHTTP(bootstrap, httptest.NewRequest(http.MethodGet, "https://api.example.com/auth/csrf-token", nil))
		var token struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(bootstrap.Body.Bytes(), &token); err != nil || token.Token == "" {
			t.Fatalf("CSRF bootstrap: %d %s", bootstrap.Code, bootstrap.Body.String())
		}
		for _, cookie := range bootstrap.Result().Cookies() {
			r.AddCookie(cookie)
		}
		r.Header.Set("X-CSRF-Token", token.Token)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func errorCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return body.Error
}

// The frontend named by App.BaseURL may call the API without being listed in
// Browser.AllowedOrigins; any other origin is still refused.
func TestBaseURLOriginIsAllowedWithoutListing(t *testing.T) {
	a := buildAuth(t, minimalOpts(WithBrowser(BrowserConfig{APIURL: "https://api.example.com"}))...)
	if got := a.Describe().Browser.AllowedOrigins; !slices.Equal(got, []string{"https://example.com"}) {
		t.Fatalf("effective origins = %v, want [https://example.com]", got)
	}

	preflight := originRequest(t, a, http.MethodOptions, "https://example.com")
	if got := preflight.Header().Get("Access-Control-Allow-Origin"); got != "https://example.com" {
		t.Fatalf("BaseURL origin preflight: Access-Control-Allow-Origin = %q", got)
	}
	// With a valid CSRF token the Origin check passes and login itself
	// answers: these credentials are wrong, so 401.
	if w := originRequest(t, a, http.MethodPost, "https://example.com"); w.Code != http.StatusUnauthorized {
		t.Fatalf("BaseURL origin login: %d %s, want 401 from the login handler", w.Code, w.Body.String())
	}

	if got := originRequest(t, a, http.MethodOptions, "https://evil.example").Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("unlisted origin got Access-Control-Allow-Origin %q", got)
	}
	if w := originRequest(t, a, http.MethodPost, "https://evil.example"); w.Code != http.StatusForbidden || errorCode(t, w) != "csrf_origin_denied" {
		t.Fatalf("unlisted origin: %d %s, want 403 csrf_origin_denied", w.Code, w.Body.String())
	}
}

// Listed origins are added to BaseURL's, and listing BaseURL again does not
// repeat it.
func TestAllowedOriginsAddToBaseURLOrigin(t *testing.T) {
	a := buildAuth(t, minimalOpts(WithBrowser(BrowserConfig{
		APIURL:         "https://api.example.com",
		AllowedOrigins: []string{"https://admin.example.com", "https://example.com"},
	}))...)
	if got, want := a.Describe().Browser.AllowedOrigins, []string{"https://example.com", "https://admin.example.com"}; !slices.Equal(got, want) {
		t.Fatalf("effective origins = %v, want %v", got, want)
	}
	if got := originRequest(t, a, http.MethodOptions, "https://admin.example.com").Header().Get("Access-Control-Allow-Origin"); got != "https://admin.example.com" {
		t.Fatalf("listed origin preflight: Access-Control-Allow-Origin = %q", got)
	}
}

func TestBaseURLOriginFollowsTheOriginRules(t *testing.T) {
	db := &sql.DB{}
	app := func(baseURL string, env Environment) Option {
		return WithApp(AppConfig{Name: "app", BaseURL: baseURL, Environment: env, Database: DatabaseConfig{Driver: DriverSQLite, DB: db}})
	}
	base := []Option{WithSecret(Secret{Current: "0123456789abcdef0123456789abcdef"}), WithMailer(noopMailer{})}

	// Outside development an http:// BaseURL is not allowed implicitly, so an
	// origin must still be listed, and the issue says why.
	_, err := NewConfig(append(base, app("http://app.example.com", EnvironmentProd), WithSecurity(SecurityConfig{AllowHTTPURLs: AllowPlaintextEmailLinks()}))...)
	var failure *ConfigError
	if !errors.As(err, &failure) {
		t.Fatalf("http BaseURL in production: err = %v, want ConfigError", err)
	}
	found := false
	for _, issue := range failure.Issues {
		if issue.Field == "Browser.AllowedOrigins" && issue.Code == ConfigRequired && strings.Contains(issue.Message, "App.BaseURL") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing Browser.AllowedOrigins issue naming App.BaseURL: %v", err)
	}

	// In development the http:// frontend is allowed like a listed origin.
	cfg, err := NewConfig(append(base, app("http://localhost:3000", EnvironmentDev))...)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.resolved.origins; !slices.Equal(got, []string{"http://localhost:3000"}) {
		t.Fatalf("development origins = %v", got)
	}
}
