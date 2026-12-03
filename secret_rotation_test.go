package goauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/port"
)

const (
	oldSecret = "old-secret-0123456789abcdef0123456789"
	newSecret = "new-secret-0123456789abcdef0123456789"
)

// codeMailer records each recipient's latest message text.
type codeMailer struct {
	mu   sync.Mutex
	last map[string]string
}

func (m *codeMailer) Send(_ context.Context, msg port.Message) error {
	to, text := msg.To, msg.Text
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.last == nil {
		m.last = map[string]string{}
	}
	m.last[to] = text
	return nil
}

func (m *codeMailer) code(t *testing.T, to string, pattern *regexp.Regexp) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	match := pattern.FindStringSubmatch(m.last[to])
	if match == nil {
		t.Fatalf("no code in the message to %s: %q", to, m.last[to])
	}
	return match[1]
}

var (
	twoFactorCode   = regexp.MustCompile(`Your code: (\S+)`)
	emailChangeCode = regexp.MustCompile(`received this message:\s+(\S+)`)
)

// rotationDB is one SQLite database shared by every Auth in a test, the way
// instances before and after a secret rotation share production storage.
func rotationDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "auth.db")+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if _, err := Migrate(t.Context(), db, MigrationOptions{Driver: "sqlite"}); err != nil {
		t.Fatal(err)
	}
	return db
}

func rotationAuth(t *testing.T, db *sql.DB, secret Secret, mailer *codeMailer, extra ...Option) *Auth {
	t.Helper()
	opts := append([]Option{
		WithApp(AppConfig{Name: "app", BaseURL: "https://example.com", Database: DatabaseConfig{Driver: DriverSQLite, DB: db}}),
		WithSecret(secret),
		WithMailer(mailer),
		WithRegistration(RegistrationConfig{AllowPublic: true, EmailPassword: true}),
	}, extra...)
	cfg, err := NewConfig(opts...)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeAuth(t, a) })
	return a
}

// rotationBrowser keeps cookies and the CSRF token across requests, and may
// switch to another instance's routes mid-flow, as a load balancer would.
type rotationBrowser struct {
	cookies map[string]*http.Cookie
	token   string
	header  http.Header // sent on every request, such as a proxy's forwarding header
}

func (b *rotationBrowser) do(t *testing.T, a *Auth, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	if err := a.Mount(mux); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, "https://example.com"+path, strings.NewReader(body))
	r.Header.Set("Origin", "https://example.com")
	r.Header.Set("Content-Type", "application/json")
	for name, values := range b.header {
		for _, value := range values {
			r.Header.Add(name, value)
		}
	}
	if method != http.MethodGet {
		r.Header.Set("X-CSRF-Token", b.token)
	}
	for _, c := range b.cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}
	if replacement := w.Header().Get("X-CSRF-Token"); replacement != "" {
		b.token = replacement
	}
	if path == "/auth/csrf-token" {
		var res struct{ Token string }
		_ = json.Unmarshal(w.Body.Bytes(), &res)
		b.token = res.Token
	}
	return w
}

// startTwoFactorLogin signs in on a up to the emailed 2FA code.
func startTwoFactorLogin(t *testing.T, a *Auth, mailer *codeMailer, email string) (*rotationBrowser, string, string) {
	t.Helper()
	if _, err := a.Register(context.Background(), api.RegisterInput{Email: email, Name: "Rotation", Password: "Rotation-password-1"}); err != nil {
		t.Fatal(err)
	}
	b := &rotationBrowser{cookies: map[string]*http.Cookie{}}
	b.do(t, a, http.MethodGet, "/auth/csrf-token", "")
	w := b.do(t, a, http.MethodPost, "/auth/login", `{"email":"`+email+`","password":"Rotation-password-1"}`)
	var login struct {
		Step        string `json:"step"`
		ChallengeID string `json:"challengeId"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &login); err != nil || login.Step != "two_factor" || login.ChallengeID == "" {
		t.Fatalf("login did not start a 2FA challenge: %d %s", w.Code, w.Body.String())
	}
	return b, login.ChallengeID, mailer.code(t, email, twoFactorCode)
}

// A browser that started signing in before a planned rotation finishes on an
// instance that already runs the new secret: its CSRF token, its 2FA
// challenge binding and its emailed code were all made with the old secret.
func TestPlannedSecretRotationKeepsInFlightSignInsWorking(t *testing.T) {
	db := rotationDB(t)
	mailer := &codeMailer{}
	twoFactor := WithTwoFactor(TwoFactorConfig{RequireEmail2FA: true})
	before := rotationAuth(t, db, Secret{Current: oldSecret}, mailer, twoFactor)
	after := rotationAuth(t, db, Secret{Current: newSecret, Previous: oldSecret}, mailer, twoFactor)

	b, challenge, code := startTwoFactorLogin(t, before, mailer, "planned@example.com")
	w := b.do(t, after, http.MethodPost, "/auth/2fa/verify", `{"challengeId":"`+challenge+`","code":"`+code+`"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("2FA after a planned rotation: %d %s", w.Code, w.Body.String())
	}
	if _, ok := b.cookies[after.cfg.browser.Cookies.Name]; !ok {
		t.Fatal("the completed sign-in set no session cookie")
	}

	// Without Previous, the same in-flight sign-in is refused at its CSRF token.
	leaked := rotationAuth(t, db, Secret{Current: newSecret}, mailer, twoFactor)
	b, challenge, code = startTwoFactorLogin(t, before, mailer, "leaked@example.com")
	w = b.do(t, leaked, http.MethodPost, "/auth/2fa/verify", `{"challengeId":"`+challenge+`","code":"`+code+`"}`)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "csrf_token_invalid") {
		t.Fatalf("old-secret sign-in after a rotation without Previous: %d %s, want 403 csrf_token_invalid", w.Code, w.Body.String())
	}
}

// An email change requested before a rotation is confirmed with Previous, and
// refused without it: as expired when RotatedAt says the request predates the
// new secret, and as invalid when RotatedAt is unset.
func TestSecretRotationEmailChangeCodes(t *testing.T) {
	db := rotationDB(t)
	mailer := &codeMailer{}
	emailChange := WithSecurity(SecurityConfig{AllowEmailChange: true})
	before := rotationAuth(t, db, Secret{Current: oldSecret}, mailer, emailChange)

	request := func(t *testing.T, email, newEmail string) (api.Actor, *api.EmailChangeResult) {
		t.Helper()
		registered, err := before.Register(context.Background(), api.RegisterInput{Email: email, Name: "Change", Password: "Rotation-password-1"})
		if err != nil {
			t.Fatal(err)
		}
		actor := api.Actor{UserID: registered.User.ID, SessionID: registered.Session.ID}
		result, err := before.Account(actor).Email.RequestChange(context.Background(), api.RequestOwnEmailChangeInput{NewEmail: newEmail, Password: "Rotation-password-1"})
		if err != nil {
			t.Fatal(err)
		}
		return actor, result
	}
	confirm := func(a *Auth, actor api.Actor, result *api.EmailChangeResult, email, newEmail string) error {
		return a.Account(actor).Email.ConfirmChange(context.Background(), api.ConfirmOwnEmailChangeInput{
			RequestID:        result.RequestID,
			CurrentEmailCode: mailer.code(t, email, emailChangeCode),
			NewEmailCode:     mailer.code(t, newEmail, emailChangeCode),
		})
	}

	t.Run("leaked secret with RotatedAt is expired", func(t *testing.T) {
		actor, result := request(t, "expired@example.com", "expired-new@example.com")
		after := rotationAuth(t, db, Secret{Current: newSecret, RotatedAt: time.Now().UTC()}, mailer, emailChange)
		if err := confirm(after, actor, result, "expired@example.com", "expired-new@example.com"); !errors.Is(err, domain.ErrEmailChangeExpired) {
			t.Fatalf("err = %v, want domain.ErrEmailChangeExpired", err)
		}
	})
	t.Run("leaked secret without RotatedAt is invalid", func(t *testing.T) {
		actor, result := request(t, "invalid@example.com", "invalid-new@example.com")
		after := rotationAuth(t, db, Secret{Current: newSecret}, mailer, emailChange)
		if err := confirm(after, actor, result, "invalid@example.com", "invalid-new@example.com"); !errors.Is(err, domain.ErrEmailChangeInvalid) {
			t.Fatalf("err = %v, want domain.ErrEmailChangeInvalid", err)
		}
	})
	t.Run("planned rotation confirms", func(t *testing.T) {
		actor, result := request(t, "planned@example.com", "planned-new@example.com")
		after := rotationAuth(t, db, Secret{Current: newSecret, Previous: oldSecret, RotatedAt: time.Now().UTC()}, mailer, emailChange)
		if err := confirm(after, actor, result, "planned@example.com", "planned-new@example.com"); err != nil {
			t.Fatalf("confirm after a planned rotation: %v", err)
		}
	})
}

func TestSecretPreviousValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		secret Secret
		field  string
	}{
		{"short previous", Secret{Current: newSecret, Previous: "short"}, "Secret.Previous"},
		{"previous equals current", Secret{Current: newSecret, Previous: newSecret}, "Secret.Previous"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewConfig(minimalOpts(WithSecret(tc.secret))...)
			var failure *ConfigError
			if !errors.As(err, &failure) || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("err = %v, want an issue on %s", err, tc.field)
			}
		})
	}
	if _, err := NewConfig(minimalOpts(WithSecret(Secret{Current: newSecret, Previous: oldSecret}))...); err != nil {
		t.Fatalf("valid rotation rejected: %v", err)
	}
}
