// Command testserver runs a disposable go-auth instance for the TypeScript
// SDK's contract tests and the local playground. It is development tooling:
// it stores data in a fresh SQLite file, keeps every email in memory and
// exposes them, plus a fake OAuth provider, under /__dev/.
//
//	go run ./tools/testserver                             # every feature on, :8090
//	go run ./tools/testserver -mode minimal -port 8091    # optional features off
//
// Flags override the environment:
//
//	PORT              listen port (default 8090)
//	GOAUTH_MODE       full (default) or minimal
//	FRONTEND_ORIGIN   comma-separated browser origins (default http://localhost:3100)
//	ADMIN_EMAIL       seeded administrator (default admin@example.com)
//	ADMIN_PASSWORD    its password (default Admin-password-1)
//
// Never expose this server: /__dev/mail hands out every verification code.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/permission"
	"github.com/nazimdjebloun/go-auth/port"
	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	if err := run(logger); err != nil {
		logger.Error("testserver stopped", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	modeFlag := flag.String("mode", env("GOAUTH_MODE", "full"), "full or minimal")
	portFlag := flag.String("port", env("PORT", "8090"), "listen port")
	flag.Parse()
	mode, port := *modeFlag, *portFlag
	if mode != "full" && mode != "minimal" {
		return fmt.Errorf("mode must be full or minimal, got %q", mode)
	}
	origins := strings.Split(env("FRONTEND_ORIGIN", "http://localhost:3100"), ",")

	dir, err := os.MkdirTemp("", "goauth-testserver-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	db, err := openSQLite(ctx, filepath.Join(dir, "goauth.db"))
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	mail := &mailbox{}
	oauth := &devProvider{origin: origins[0]}
	opts := []goauth.Option{
		goauth.WithApp(goauth.AppConfig{
			Name:        "go-auth SDK playground",
			BaseURL:     origins[0],
			Environment: goauth.EnvironmentDev,
			Database:    goauth.DatabaseConfig{DB: db, Driver: goauth.DriverSQLite},
		}),
		goauth.WithSecret(goauth.Secret{Current: "testserver-secret-not-for-production-0123456789"}),
		goauth.WithPasswordHashing(goauth.PasswordHashingConfig{BcryptCost: bcrypt.MinCost}),
		goauth.WithMailer(mail),
		goauth.WithLogger(logger),
		goauth.WithBrowser(goauth.BrowserConfig{AllowedOrigins: origins[1:]}),
		goauth.WithRateLimit(goauth.RateLimitConfig{Disabled: true}),
	}
	if mode == "full" {
		opts = append(opts,
			goauth.WithAuthentication(goauth.AuthenticationConfig{EmailPassword: true, OAuth: true}),
			goauth.WithRegistration(goauth.RegistrationConfig{
				EmailPassword:            true,
				OAuth:                    true,
				InviteSignup:             true,
				AllowPublic:              true,
				RequireEmailVerification: true,
				// The SDK tests resend codes back to back.
				VerificationResendInterval: -1,
			}),
			goauth.WithProvider(oauth),
			goauth.WithSecurity(goauth.SecurityConfig{AllowEmailChange: true}),
			goauth.WithOrganizations(goauth.OrganizationConfig{Enabled: true}),
			goauth.WithAppPermissions(goauth.AppPermissionsConfig{
				Enabled:               true,
				EnabledManagementHTTP: true,
				Permissions: []permission.AppPermission{
					permission.App("reports.read", "Read reports", "View the reports page").DefaultFor(permission.AppUser),
					permission.App("billing.manage", "Manage billing", "Change the plan and payment details"),
				},
			}),
			goauth.WithOrgPermissions(goauth.OrgPermissionsConfig{
				Enabled:               true,
				EnabledManagementHTTP: true,
				Permissions: []permission.OrgPermission{
					permission.Org("projects.read", "Read projects", "View projects").DefaultFor(permission.OrgAdmin, permission.OrgMember),
					permission.Org("projects.write", "Write projects", "Create and edit projects").DefaultFor(permission.OrgAdmin),
				},
			}),
		)
	} else {
		opts = append(opts, goauth.WithRegistration(goauth.RegistrationConfig{EmailPassword: true, AllowPublic: true}))
	}

	cfg, err := goauth.NewConfig(opts...)
	if err != nil {
		return err
	}
	auth, err := goauth.New(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = auth.Close() }()

	if _, err := auth.Trusted().Auth.SeedAdmin(ctx, api.SeedAdminInput{
		Email:    env("ADMIN_EMAIL", "admin@example.com"),
		Password: env("ADMIN_PASSWORD", "Admin-password-1"),
		Name:     "Admin",
	}); err != nil {
		return fmt.Errorf("seed admin: %w", err)
	}

	mux := http.NewServeMux()
	if err := auth.Mount(mux); err != nil {
		return err
	}
	mux.HandleFunc("GET /__dev/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]string{"mode": mode})
	})
	mux.HandleFunc("GET /__dev/mail", mail.serve)
	mux.HandleFunc("DELETE /__dev/mail", func(w http.ResponseWriter, _ *http.Request) {
		mail.reset()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /__dev/oauth/authorize", oauth.authorize)

	srv := &http.Server{
		Addr:              "127.0.0.1:" + port,
		Handler:           auth.JSONErrors(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	fmt.Fprintf(os.Stderr, "go-auth testserver (%s) listening on http://%s\n", mode, srv.Addr)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		return err
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func openSQLite(ctx context.Context, path string) (*sql.DB, error) {
	dsn := "file:" + filepath.ToSlash(path) + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := goauth.Migrate(ctx, db, goauth.MigrationOptions{Driver: "sqlite"}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply the go-auth schema: %w", err)
	}
	return db, nil
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

// mailbox keeps every message so tests and the playground inbox can read
// codes and links from the template data.
type mailbox struct {
	mu       sync.Mutex
	messages []mail
}

type mail struct {
	To      string    `json:"to"`
	Subject string    `json:"subject"`
	Kind    string    `json:"kind"`
	Data    any       `json:"data"`
	SentAt  time.Time `json:"sentAt"`
}

func (m *mailbox) Send(_ context.Context, msg port.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.messages = append(m.messages, mail{To: msg.To, Subject: msg.Subject, Kind: string(msg.Kind()), Data: msg.Data, SentAt: time.Now().UTC()})
	return nil
}

func (m *mailbox) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.messages = nil
}

// serve lists messages newest first, optionally only those to ?to=.
func (m *mailbox) serve(w http.ResponseWriter, r *http.Request) {
	to := r.URL.Query().Get("to")
	m.mu.Lock()
	found := make([]mail, 0, len(m.messages))
	for i := len(m.messages) - 1; i >= 0; i-- {
		if to == "" || strings.EqualFold(m.messages[i].To, to) {
			found = append(found, m.messages[i])
		}
	}
	m.mu.Unlock()
	writeJSON(w, map[string]any{"messages": found})
}

// devProvider is a fake OAuth provider named "dev". Its consent screen is
// /__dev/oauth/authorize, which signs in whichever email the caller names.
type devProvider struct{ origin string }

func (p *devProvider) Name() string { return "dev" }

// AuthURL points at the consent screen through the playground's /api proxy,
// so the state cookie and the callback share the browser's origin.
func (p *devProvider) AuthURL(state, codeChallenge string) string {
	q := url.Values{"state": {state}, "code_challenge": {codeChallenge}}
	return p.origin + "/api/__dev/oauth/authorize?" + q.Encode()
}

// Exchange trusts the code, which is the email the consent screen chose.
func (p *devProvider) Exchange(_ context.Context, code, _ string) (*port.OAuthProfile, error) {
	email := strings.TrimSpace(strings.ToLower(code))
	if !strings.Contains(email, "@") {
		return nil, errors.New("dev provider: code is not an email")
	}
	name, _, _ := strings.Cut(email, "@")
	return &port.OAuthProfile{
		Provider:       "dev",
		ProviderUserID: "dev:" + email,
		Email:          email,
		EmailVerified:  true,
		Name:           name,
	}, nil
}

// authorize renders a one-field consent form, or redirects straight to the
// callback when ?email= is given (used by automated tests).
func (p *devProvider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	if email := q.Get("email"); email != "" {
		cb := url.Values{"code": {email}, "state": {state}}
		http.Redirect(w, r, "/api/auth/oauth/dev/callback?"+cb.Encode(), http.StatusFound)
		return
	}
	if q.Get("deny") != "" {
		cb := url.Values{"error": {"access_denied"}, "state": {state}}
		http.Redirect(w, r, "/api/auth/oauth/dev/callback?"+cb.Encode(), http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><title>Dev OAuth</title>
<body style="font-family:system-ui;max-width:28rem;margin:4rem auto">
<h1>Dev OAuth provider</h1><p>Sign in to the playground as any email.</p>
<form method="get"><input type="hidden" name="state" value="%[1]s">
<input name="email" type="email" required placeholder="you@example.com" style="width:100%%;padding:.5rem">
<p><button>Continue</button> <a href="?deny=1&amp;state=%[1]s">Deny</a></p></form></body>`, html.EscapeString(state))
}
