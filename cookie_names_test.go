package goauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// CSRFName and AdminCSRFName rename the CSRF cookies of both contexts, and
// mutations pass CSRF with the renamed cookies alone.
func TestCSRFCookieNamesAreConfigurable(t *testing.T) {
	a := buildAuth(t, minimalOpts(WithBrowser(BrowserConfig{Cookies: CookieConfig{CSRFName: "shop_csrf", AdminCSRFName: "shop_admin_csrf"}}))...)
	mux := http.NewServeMux()
	if err := a.Mount(mux); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		scope, cookie, login string
	}{
		{"", "shop_csrf", "/auth/login"},
		{"admin", "shop_admin_csrf", "/auth/admin/login"},
	} {
		bootstrap := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://example.com/auth/csrf-token", nil)
		if tc.scope != "" {
			r.Header.Set("X-GoAuth-Session", tc.scope)
		}
		mux.ServeHTTP(bootstrap, r)
		var token struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(bootstrap.Body.Bytes(), &token); err != nil || token.Token == "" {
			t.Fatalf("%s bootstrap: %d %s", tc.cookie, bootstrap.Code, bootstrap.Body.String())
		}
		names := map[string]bool{}
		for _, c := range bootstrap.Result().Cookies() {
			names[c.Name] = true
		}
		if !names[tc.cookie] || names["_csrf"] || names["_goauth_admin_csrf"] {
			t.Fatalf("context %q set cookies %v, want %s instead of the default", tc.scope, names, tc.cookie)
		}

		// Wrong credentials: a 401 from the login handler means CSRF passed.
		login := httptest.NewRequest(http.MethodPost, "https://example.com"+tc.login, strings.NewReader(`{"email":"nobody@example.com","password":"Wrong-password-1"}`))
		login.Header.Set("Origin", "https://example.com")
		login.Header.Set("Content-Type", "application/json")
		login.Header.Set("X-CSRF-Token", token.Token)
		if tc.scope != "" {
			login.Header.Set("X-GoAuth-Session", tc.scope)
		}
		for _, c := range bootstrap.Result().Cookies() {
			login.AddCookie(c)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, login)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s login with renamed CSRF cookie: %d %s, want 401", tc.cookie, w.Code, w.Body.String())
		}
	}
}
