package goauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
)

func TestSiteComparesRegistrableDomains(t *testing.T) {
	for host, want := range map[string]string{
		"api.example.com":      "example.com",
		"admin.example.com":    "example.com",
		"Example.COM.":         "example.com",
		"example.com":          "example.com",
		"localhost":            "localhost",
		"127.0.0.1":            "127.0.0.1",
		"::1":                  "::1",
		"my-panel.netlify.app": "netlify.app",
		"deep.api.example.org": "example.org",
		"shop.example.co.uk":   "co.uk", // the documented miss: never a false "different"
	} {
		if got := site(host); got != want {
			t.Errorf("site(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestCrossSiteFrontendNeedsSameSiteNone(t *testing.T) {
	db := &sql.DB{}
	config := func(baseURL string, env Environment, browser BrowserConfig) error {
		_, err := NewConfig(
			WithApp(AppConfig{Name: "app", BaseURL: baseURL, Environment: env, Database: DatabaseConfig{Driver: DriverSQLite, DB: db}}),
			WithSecret(Secret{Current: "0123456789abcdef0123456789abcdef"}),
			WithMailer(noopMailer{}),
			WithBrowser(browser),
		)
		return err
	}
	issue := func(t *testing.T, err error, field, mode string) {
		t.Helper()
		var failure *ConfigError
		if !errors.As(err, &failure) {
			t.Fatalf("err = %v, want a ConfigError", err)
		}
		for _, i := range failure.Issues {
			if i.Field == field && i.Code == ConfigConflict && strings.Contains(i.Message, "SameSite="+mode) {
				return
			}
		}
		t.Fatalf("no cross-site issue on %s: %v", field, err)
	}

	t.Run("app and admin on sibling subdomains", func(t *testing.T) {
		if err := config("https://app.example.com", EnvironmentProd, BrowserConfig{
			APIURL: "https://api.example.com", AllowedOrigins: []string{"https://admin.example.com"},
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("admin panel on another site with Lax", func(t *testing.T) {
		err := config("https://app.example.com", EnvironmentProd, BrowserConfig{
			APIURL: "https://api.example.com", AllowedOrigins: []string{"https://admin.example.com", "https://my-panel.netlify.app"},
		})
		issue(t, err, "Browser.AllowedOrigins[1]", "Lax")
		if strings.Contains(err.Error(), "Browser.AllowedOrigins[0]") || strings.Contains(err.Error(), "App.BaseURL") {
			t.Fatalf("same-site origins were reported: %v", err)
		}
	})
	t.Run("Strict names its mode", func(t *testing.T) {
		err := config("https://app.example.com", EnvironmentProd, BrowserConfig{
			APIURL: "https://api.example.com", AllowedOrigins: []string{"https://my-panel.netlify.app"},
			Cookies: CookieConfig{SameSite: http.SameSiteStrictMode},
		})
		issue(t, err, "Browser.AllowedOrigins[0]", "Strict")
	})
	t.Run("BaseURL on another site", func(t *testing.T) {
		err := config("https://shop.example.com", EnvironmentProd, BrowserConfig{APIURL: "https://api.backend.example.net"})
		issue(t, err, "App.BaseURL", "Lax")
	})
	t.Run("another site with None", func(t *testing.T) {
		if err := config("https://app.example.com", EnvironmentProd, BrowserConfig{
			APIURL: "https://api.example.com", AllowedOrigins: []string{"https://my-panel.netlify.app"},
			Cookies: CookieConfig{SameSite: http.SameSiteNoneMode},
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("localhost ports are one site", func(t *testing.T) {
		if err := config("http://localhost:3000", EnvironmentDev, BrowserConfig{
			APIURL: "http://localhost:8080", AllowedOrigins: []string{"http://localhost:5173"},
		}); err != nil {
			t.Fatal(err)
		}
	})
}

// An admin panel deployed on its own site signs in against the API with
// SameSite=None, through the admin 2FA challenge, and every cookie the API
// sets on the way can travel cross-site.
func TestAdminPanelOnAnotherSiteSignsIn(t *testing.T) {
	const panel = "https://my-panel.netlify.app"
	db := rotationDB(t)
	mailer := &codeMailer{}
	cfg, err := NewConfig(
		WithApp(AppConfig{Name: "app", BaseURL: "https://app.example.com", Database: DatabaseConfig{Driver: DriverSQLite, DB: db}}),
		WithSecret(Secret{Current: newSecret}),
		WithMailer(mailer),
		WithRegistration(RegistrationConfig{AllowPublic: true, EmailPassword: true}),
		WithBrowser(BrowserConfig{
			APIURL:         "https://api.example.com",
			AllowedOrigins: []string{panel},
			Cookies:        CookieConfig{SameSite: http.SameSiteNoneMode},
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeAuth(t, a) })
	registered, err := a.Register(context.Background(), api.RegisterInput{Email: "admin@example.com", Name: "Admin", Password: "Rotation-password-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), "UPDATE users SET role='admin' WHERE id=$1", registered.User.ID); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	if err := a.Mount(mux); err != nil {
		t.Fatal(err)
	}

	cookies := map[string]*http.Cookie{}
	token := ""
	send := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://api.example.com"+path, strings.NewReader(body))
		r.Header.Set("Origin", panel)
		r.Header.Set("X-GoAuth-Session", "admin")
		r.Header.Set("Content-Type", "application/json")
		if method != http.MethodGet {
			r.Header.Set("X-CSRF-Token", token)
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if got := w.Header().Get("Access-Control-Allow-Origin"); got != panel {
			t.Fatalf("%s %s: Access-Control-Allow-Origin = %q, want the panel", method, path, got)
		}
		for _, c := range w.Result().Cookies() {
			if c.MaxAge >= 0 && (c.SameSite != http.SameSiteNoneMode || !c.Secure) {
				t.Fatalf("%s %s set %s with SameSite=%v Secure=%v; a cross-site panel needs SameSite=None and Secure", method, path, c.Name, c.SameSite, c.Secure)
			}
			if c.MaxAge < 0 {
				delete(cookies, c.Name)
			} else {
				cookies[c.Name] = c
			}
		}
		if replacement := w.Header().Get("X-CSRF-Token"); replacement != "" {
			token = replacement
		}
		return w
	}

	w := send(http.MethodGet, "/auth/csrf-token", "")
	var bootstrap struct{ Token string }
	if err := json.Unmarshal(w.Body.Bytes(), &bootstrap); err != nil || bootstrap.Token == "" {
		t.Fatalf("bootstrap: %d %s", w.Code, w.Body.String())
	}
	token = bootstrap.Token

	w = send(http.MethodPost, "/auth/admin/login", `{"email":"admin@example.com","password":"Rotation-password-1"}`)
	var login struct {
		Step        string `json:"step"`
		ChallengeID string `json:"challengeId"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &login); err != nil || w.Code != http.StatusOK {
		t.Fatalf("admin login: %d %s", w.Code, w.Body.String())
	}
	if login.Step != "two_factor" {
		t.Fatalf("admin login skipped the admin 2FA challenge: %s", w.Body.String())
	}
	code := mailer.code(t, "admin@example.com", twoFactorCode)
	if w = send(http.MethodPost, "/auth/2fa/verify", `{"challengeId":"`+login.ChallengeID+`","code":"`+code+`"}`); w.Code != http.StatusOK {
		t.Fatalf("admin 2FA: %d %s", w.Code, w.Body.String())
	}
	if cookies[cfg.browser.Cookies.AdminName] == nil {
		t.Fatalf("no admin session cookie after 2FA; cookies: %v", cookies)
	}
	w = send(http.MethodGet, "/auth/me", "")
	var me struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil || w.Code != http.StatusOK || me.User.ID != registered.User.ID {
		t.Fatalf("admin /auth/me: %d %s", w.Code, w.Body.String())
	}
}
