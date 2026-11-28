package integration_test

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/internal/testdb"

	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/port"
)

// newPostgresTestAuth builds a *goauth.Auth directly rather than returning
// an intermediate goauth.Config — the config type is unexported (NewConfig
// is the only supported way to build one), so external packages can't name
// it as a variable/return type.
func newPostgresTestAuth(db *sql.DB, mailer port.Mailer) (*goauth.Auth, error) {
	cfg, err := goauth.NewConfig(
		goauth.WithPasswordHashing(goauth.PasswordHashingConfig{BcryptCost: 4}),
		goauth.WithRegistration(goauth.RegistrationConfig{EmailPassword: true, AllowPublic: true}),
		goauth.WithApp(goauth.AppConfig{
			Name:    "TestAppPG",
			BaseURL: "http://localhost:8080",
			Database: goauth.DatabaseConfig{
				DB:     db,
				Driver: goauth.DriverPostgres,
			}, Environment: goauth.EnvironmentDev,
		}),
		goauth.WithSession(goauth.SessionConfig{
			TTL:      1 * time.Hour,
			IdleTTL:  1 * time.Hour,
			TokenTTL: 1 * time.Hour,
		}),

		goauth.WithBrowser(goauth.BrowserConfig{AllowedOrigins: []string{"http://localhost:8080"}, Cookies: goauth.CookieConfig{Name: "goauth_session"}}), goauth.WithSecurity(goauth.SecurityConfig{
			AllowHTTPURLs: goauth.AllowPlaintextEmailLinks(),
		}),

		goauth.WithMailer(mailer),
		goauth.WithSecret(goauth.Secret{Current: "0123456789abcdef0123456789abcdef"}),
	)
	if err != nil {
		return nil, err
	}
	return goauth.New(context.Background(), cfg)
}

// postgresTestDB creates a dedicated goauth_test_db database (isolated from the
// user's database), applies the schema, and returns a connection to it.
// The returned cleanup function drops the test database entirely.
func postgresTestDB(t *testing.T, dsn string) (*sql.DB, func()) {
	t.Helper()
	return testdb.Open(t, "postgres", dsn), func() {}
}

func TestPostgres_RegisterAndValidateSession(t *testing.T) {
	dsn := os.Getenv("GOAUTH_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GOAUTH_POSTGRES_DSN not set")
	}

	db, cleanup := postgresTestDB(t, dsn)
	defer cleanup()

	mailer := &testMailer{}
	migrateDB(t, db, "postgres")
	a, err := newPostgresTestAuth(db, mailer)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAuth(t, a)

	ctx := context.Background()

	// Register
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "alice@pg.test",
		Password: validTestPassword(),
		Name:     "Alice",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if res.SessionToken == "" {
		t.Fatal("session token missing after register")
	}

	// Validate session
	user, session, aerr := a.Trusted().Auth.ValidateSession(ctx, res.SessionToken)
	if aerr != nil {
		t.Fatal("ValidateSession:", aerr)
	}
	if user.ID != res.User.ID {
		t.Error("user ID mismatch")
	}
	if session.ID != res.Session.ID {
		t.Error("session ID mismatch")
	}

	// Session token hash in DB is SHA256, not raw
	var tokHash string
	if err := db.QueryRow("SELECT token_hash FROM sessions WHERE id = $1", session.ID).Scan(&tokHash); err != nil {
		t.Fatal(err)
	}
	if tokHash == res.SessionToken {
		t.Error("raw session token stored in DB")
	}
	if tokHash != sha256Hex(res.SessionToken) {
		t.Error("session token hash mismatch")
	}

	// Logout
	if aerr := a.Trusted().Auth.Logout(ctx, session.ID); aerr != nil {
		t.Fatal(aerr)
	}

	// Validate after logout should fail
	_, _, aerr = a.Trusted().Auth.ValidateSession(ctx, res.SessionToken)
	if aerr == nil {
		t.Error("expected error after session revoked")
	}
}

func TestPostgres_PasswordReset(t *testing.T) {
	dsn := os.Getenv("GOAUTH_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GOAUTH_POSTGRES_DSN not set")
	}

	db, cleanup := postgresTestDB(t, dsn)
	defer cleanup()

	mailer := &testMailer{}
	migrateDB(t, db, "postgres")
	a, err := newPostgresTestAuth(db, mailer)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAuth(t, a)

	ctx := context.Background()

	// Register (admin email skips verified check for login)
	if _, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "admin@pg.test",
		Password: validTestPassword(),
		Name:     "Admin",
	}); aerr != nil {
		t.Fatal(aerr)
	}

	// Forgot password
	if aerr := a.Services().Password.ForgotPassword(ctx, api.ForgotPasswordInput{
		Email: "admin@pg.test",
	}); aerr != nil {
		t.Fatal(aerr)
	}

	resetToken := mailer.waitForResetToken(t)
	if resetToken == "" {
		t.Fatal("could not extract reset token from email")
	}

	// Reset password
	if aerr := a.Services().Password.ResetPassword(ctx, api.ResetPasswordInput{
		Code:        resetToken,
		NewPassword: "NewP@sswd2",
	}); aerr != nil {
		t.Fatal(aerr)
	}

	// Login with new password
	if _, aerr := a.Services().Auth.Login(ctx, api.LoginInput{
		Email:    "admin@pg.test",
		Password: "NewP@sswd2",
	}); aerr != nil {
		t.Fatal("login with new password failed:", aerr)
	}
}
