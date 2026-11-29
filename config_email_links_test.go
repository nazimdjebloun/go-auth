package goauth

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/port"
)

// boolPtr spells the RedisConfig switches inline: Tokens: boolPtr(false).
func boolPtr(v bool) *bool { return &v }

// emailLinkOpts is a services-transport config, so browser origin rules stay
// out of the way, with the given BaseURL and environment.
func emailLinkOpts(baseURL string, env Environment, extra ...Option) []Option {
	return append([]Option{
		WithTransport(TransportServices),
		WithApp(AppConfig{Name: "app", BaseURL: baseURL, Environment: env, Database: DatabaseConfig{Driver: DriverSQLite, DB: &sql.DB{}}}),
		WithSecret(Secret{Current: "0123456789abcdef0123456789abcdef"}),
		WithMailer(noopMailer{}),
	}, extra...)
}

// startAuth runs NewConfig and New on exactly these options, unlike
// buildAuth, which replaces the App section with its own.
func startAuth(t *testing.T, opts ...Option) *Auth {
	t.Helper()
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

func emailLinkIssue(err error) *ConfigIssue {
	var failure *ConfigError
	if !errors.As(err, &failure) {
		return nil
	}
	for i := range failure.Issues {
		if failure.Issues[i].Field == "App.BaseURL" && failure.Issues[i].Code == ConfigInsecure {
			return &failure.Issues[i]
		}
	}
	return nil
}

func TestEmailLinkSchemeIsCheckedAtStartup(t *testing.T) {
	insecure := WithSecurity(SecurityConfig{InsecureEmailLinks: true})
	tests := []struct {
		name      string
		baseURL   string
		env       Environment
		extra     []Option
		wantIssue bool
		allowHTTP bool // resolved send-time check, when NewConfig succeeds
	}{
		{"dev http", "http://localhost:3000", EnvironmentDev, nil, false, true},
		{"dev http with escape", "http://localhost:3000", EnvironmentDev, []Option{insecure}, false, true},
		{"dev https", "https://app.example.com", EnvironmentDev, nil, false, true},
		{"prod https", "https://app.example.com", EnvironmentProd, nil, false, false},
		{"prod https with escape", "https://app.example.com", EnvironmentProd, []Option{insecure}, false, true},
		{"prod http", "http://app.example.com", EnvironmentProd, nil, true, false},
		{"staging http", "http://app.example.com", EnvironmentStaging, nil, true, false},
		{"unset environment http", "http://app.example.com", "", nil, true, false},
		{"prod http with escape", "http://app.example.com", EnvironmentProd, []Option{insecure}, false, true},
		{"staging http with escape", "http://app.example.com", EnvironmentStaging, []Option{insecure}, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := NewConfig(emailLinkOpts(tt.baseURL, tt.env, tt.extra...)...)
			issue := emailLinkIssue(err)
			if tt.wantIssue {
				if issue == nil {
					t.Fatalf("NewConfig error = %v, want an App.BaseURL ConfigInsecure issue", err)
				}
				for _, want := range []string{"https:// BaseURL", "InsecureEmailLinks: true", "EnvironmentDev"} {
					if !strings.Contains(issue.Message, want) {
						t.Errorf("issue %q does not mention %q", issue.Message, want)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("NewConfig: %v", err)
			}
			if cfg.resolved.allowHTTPURLs != tt.allowHTTP {
				t.Errorf("send-time allowHTTP = %v, want %v", cfg.resolved.allowHTTPURLs, tt.allowHTTP)
			}
		})
	}
}

// An unset environment means production, so the issue explains how to opt
// into dev for a local setup; an explicit one doesn't need that hint.
func TestEmailLinkIssueExplainsTheDefaultEnvironment(t *testing.T) {
	_, err := NewConfig(emailLinkOpts("http://localhost:3000", "")...)
	if issue := emailLinkIssue(err); issue == nil || !strings.Contains(issue.Message, "App.Environment is unset") {
		t.Fatalf("unset environment: err = %v, want the environment hint", err)
	}
	_, err = NewConfig(emailLinkOpts("http://app.example.com", EnvironmentProd)...)
	if issue := emailLinkIssue(err); issue == nil || strings.Contains(issue.Message, "App.Environment is unset") {
		t.Fatalf("explicit prod: err = %v, want the issue without the environment hint", err)
	}
}

// Without a mailer go-auth sends no email, so an http:// BaseURL (left for
// OAuth's callback redirect, which carries no token) is not an email issue.
func TestEmailLinkCheckSkipsConfigsThatSendNoEmail(t *testing.T) {
	cfg, err := NewConfig(
		WithTransport(TransportServices),
		WithApp(AppConfig{Name: "app", BaseURL: "http://app.example.com", Environment: EnvironmentProd, Database: DatabaseConfig{Driver: DriverSQLite, DB: &sql.DB{}}}),
		WithSecret(Secret{Current: "0123456789abcdef0123456789abcdef"}),
		WithTwoFactor(TwoFactorConfig{DisableAdminTwoFactor: true}),
	)
	if issue := emailLinkIssue(err); issue != nil {
		t.Fatalf("no mailer: got %q, want no email-link issue", issue.Message)
	}
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	if cfg.plaintextEmailLinks() {
		t.Error("plaintextEmailLinks = true without a mailer")
	}
}

// SMTP configured through WithEmail sends email just as a custom mailer does.
func TestEmailLinkCheckCoversSMTP(t *testing.T) {
	_, err := NewConfig(
		WithTransport(TransportServices),
		WithApp(AppConfig{Name: "app", BaseURL: "http://app.example.com", Environment: EnvironmentProd, Database: DatabaseConfig{Driver: DriverSQLite, DB: &sql.DB{}}}),
		WithSecret(Secret{Current: "0123456789abcdef0123456789abcdef"}),
		WithEmail(EmailConfig{Host: "smtp.example.com", Port: 587, From: "noreply@example.com"}),
	)
	if emailLinkIssue(err) == nil {
		t.Fatalf("SMTP with http BaseURL in prod: err = %v, want the email-link issue", err)
	}
}

type staticTemplates struct{}

func (staticTemplates) Render(port.TemplateData) (port.TemplateResult, error) {
	return port.TemplateResult{Subject: "s", HTML: "h", Text: "t"}, nil
}

// A custom TemplateProvider renders its own body, but the link it is handed
// is still BaseURL plus a token, so the startup check applies to it too.
func TestEmailLinkCheckAppliesToCustomTemplates(t *testing.T) {
	_, err := NewConfig(emailLinkOpts("http://app.example.com", EnvironmentProd, WithTemplates(staticTemplates{}))...)
	if emailLinkIssue(err) == nil {
		t.Fatalf("custom templates with http BaseURL in prod: err = %v, want the email-link issue", err)
	}
}

// New warns on every start that accepts plaintext links outside dev, and
// stays quiet whenever links are https:// or the environment is dev.
func TestNewWarnsAboutPlaintextEmailLinks(t *testing.T) {
	const warning = "email links use http:// outside dev"
	tests := []struct {
		name    string
		baseURL string
		env     Environment
		want    bool
	}{
		{"prod http with escape", "http://app.example.com", EnvironmentProd, true},
		{"staging http with escape", "http://app.example.com", EnvironmentStaging, true},
		{"prod https with escape", "https://app.example.com", EnvironmentProd, false},
		{"dev http with escape", "http://localhost:3000", EnvironmentDev, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))
			startAuth(t, append(emailLinkOpts(tt.baseURL, tt.env, WithSecurity(SecurityConfig{InsecureEmailLinks: true}), WithLogger(logger)),
				WithApp(AppConfig{Name: "app", BaseURL: tt.baseURL, Environment: tt.env, Database: DatabaseConfig{Driver: DriverSQLite, DB: rotationDB(t)}}))...)
			if got := strings.Contains(buf.String(), warning); got != tt.want {
				t.Errorf("warning logged = %v, want %v; log:\n%s", got, tt.want, buf.String())
			}
		})
	}
}

// The failure this check replaces: production with an http:// BaseURL used
// to start, and every reset email was then dropped at send time while
// ForgotPassword still reported success. With the escape set, the email now
// arrives carrying the http:// link the operator accepted.
func TestInsecureEmailLinksDeliversTheResetEmail(t *testing.T) {
	db := rotationDB(t)
	mailer := &codeMailer{}
	a := startAuth(t,
		WithTransport(TransportServices),
		WithApp(AppConfig{Name: "app", BaseURL: "http://app.example.com", Environment: EnvironmentProd, Database: DatabaseConfig{Driver: DriverSQLite, DB: db}}),
		WithSecret(Secret{Current: newSecret}),
		WithMailer(mailer),
		WithPasswordHashing(PasswordHashingConfig{BcryptCost: 4}),
		WithRegistration(RegistrationConfig{AllowPublic: true, EmailPassword: true}),
		WithSecurity(SecurityConfig{InsecureEmailLinks: true}),
		WithLogger(slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))),
	)
	const email = "reset@example.com"
	if _, err := a.Register(context.Background(), api.RegisterInput{Email: email, Name: "Reset", Password: "Rotation-password-1"}); err != nil {
		t.Fatal(err)
	}
	if err := a.Services().Password.ForgotPassword(context.Background(), api.ForgotPasswordInput{Email: email}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		mailer.mu.Lock()
		text := mailer.last[email]
		mailer.mu.Unlock()
		if strings.Contains(text, "http://app.example.com/reset-password?token=") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no reset email with the http:// link arrived; last message: %q", text)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
