package integration_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/internal/testdb"

	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/port"
	_ "modernc.org/sqlite"
)

func migrateDB(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	if _, err := goauth.Migrate(t.Context(), db, goauth.MigrationOptions{Driver: driver}); err != nil {
		t.Fatal(err)
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// testMailer captures email bodies so tests can extract raw tokens sent by the
// forgot-password and invite flows.
type testMailer struct {
	mu     sync.Mutex
	bodies []string
}

func (m *testMailer) Send(_ context.Context, _, _, _, text string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bodies = append(m.bodies, text)
	return nil
}

func (m *testMailer) lastBody() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.bodies) == 0 {
		return ""
	}
	return m.bodies[len(m.bodies)-1]
}

func (m *testMailer) waitForResetToken(t *testing.T) string {
	t.Helper()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if raw := extractTokenFromEmail(m.lastBody()); raw != "" {
			return raw
		}
		select {
		case <-ticker.C:
		case <-timer.C:
			t.Fatal("queued recovery did not deliver a reset email")
			return ""
		}
	}
}

// ---------------------------------------------------------------------------
// SQLite helpers
// ---------------------------------------------------------------------------

func newTestDB(t *testing.T) (*sql.DB, func()) {
	t.Helper()
	db := testdb.OpenSelected(t)
	return db, func() {}
}

// newTestAuth builds a *goauth.Auth directly rather than returning an
// intermediate goauth.Config — the config type is unexported (NewConfig is
// the only supported way to build one), so external packages can't name it
// as a variable/return type.
func newTestAuth(db *sql.DB, mailer port.Mailer, auditOptions ...goauth.AuditConfig) (*goauth.Auth, error) {
	auditCfg := goauth.AuditConfig{Enabled: true}
	if len(auditOptions) > 0 {
		auditCfg = auditOptions[0]
	}
	return newTestAuthWithOptions(db, mailer, goauth.WithAudit(auditCfg))
}

func newTestAuthWithOptions(db *sql.DB, mailer port.Mailer, options ...goauth.Option) (*goauth.Auth, error) {
	defaults := []goauth.Option{
		goauth.WithPasswordHashing(goauth.PasswordHashingConfig{BcryptCost: 4}),
		goauth.WithApp(goauth.AppConfig{
			Name:    "TestApp",
			BaseURL: "http://localhost:8080",
			Database: goauth.DatabaseConfig{
				DB:     db,
				Driver: testAuthDriver(db),
			}, Environment: goauth.EnvironmentDev,
		}),
		goauth.WithSession(goauth.SessionConfig{
			TTL:             1 * time.Hour,
			IdleTTL:         1 * time.Hour,
			RefreshTokenTTL: 1 * time.Hour,
			TokenTTL:        1 * time.Hour,
			// Off, so refresh-token reuse is detected immediately rather than
			// tolerated for the default 5s — see TestRefreshToken_E2E.
			GraceWindow: goauth.Duration(0),
		}),

		goauth.WithBrowser(goauth.BrowserConfig{AllowedOrigins: []string{"http://localhost:8080"}, Cookies: goauth.CookieConfig{Name: "goauth_session"}}), goauth.WithSecurity(goauth.SecurityConfig{
			AllowHTTPURLs: goauth.AllowPlaintextEmailLinks(),
		}),
		goauth.WithRegistration(goauth.RegistrationConfig{
			EmailPassword:       true,
			OAuth:               false,
			InviteSignup:        true,
			AllowPublic:         true,
			InviteTTL:           1 * time.Hour,
			VerificationCodeTTL: 1 * time.Hour,
		}),

		goauth.WithMailer(mailer),
		goauth.WithSecret(goauth.Secret{Current: "0123456789abcdef0123456789abcdef"}),
		goauth.WithAudit(goauth.AuditConfig{Enabled: true}),
	}
	cfg, err := goauth.NewConfig(append(defaults, options...)...)
	if err != nil {
		return nil, err
	}
	return goauth.New(context.Background(), cfg)
}

// closeAuth closes a test's Auth and fails the test if shutdown reports an
// error, so every test also checks that background work stops cleanly.
func closeAuth(tb testing.TB, a *goauth.Auth) {
	tb.Helper()
	if err := a.Close(); err != nil {
		tb.Errorf("Auth.Close: %v", err)
	}
}

func openAuth(t *testing.T, db *sql.DB, mailer port.Mailer, options ...goauth.Option) *goauth.Auth {
	t.Helper()
	migrateDB(t, db, testdb.Driver(db))
	a, err := newTestAuthWithOptions(db, mailer, options...)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// newTestAuth2FA is newTestAuth with a caller-supplied TwoFactorConfig and
// RegistrationConfig layered on top of the same sane defaults. 2FA tests each
// need a different combination of RequireEmail2FA / DefaultTwoFactorEnabled /
// DisableTwoFactorChallengeBinding / RequireEmailVerification, which
// newTestAuth's one fixed config doesn't cover.
func newTestAuth2FA(db *sql.DB, mailer port.Mailer, twoFactor goauth.TwoFactorConfig, reg goauth.RegistrationConfig) (*goauth.Auth, error) {
	sec := goauth.SecurityConfig{}
	if sec.AllowHTTPURLs == nil {
		sec.AllowHTTPURLs = goauth.AllowPlaintextEmailLinks()
	}

	reg.EmailPassword = true
	reg.OAuth = false
	reg.InviteSignup = true
	reg.AllowPublic = true
	if reg.InviteTTL == 0 {
		reg.InviteTTL = 1 * time.Hour
	}
	if reg.VerificationCodeTTL == 0 {
		reg.VerificationCodeTTL = 1 * time.Hour
	}

	cfg, err := goauth.NewConfig(
		goauth.WithPasswordHashing(goauth.PasswordHashingConfig{BcryptCost: 4}),
		goauth.WithApp(goauth.AppConfig{
			Name:    "TestApp",
			BaseURL: "http://localhost:8080",
			Database: goauth.DatabaseConfig{
				DB:     db,
				Driver: testAuthDriver(db),
			}, Environment: goauth.EnvironmentDev,
		}),
		goauth.WithSession(goauth.SessionConfig{
			TTL:             1 * time.Hour,
			IdleTTL:         1 * time.Hour,
			RefreshTokenTTL: 1 * time.Hour,
			TokenTTL:        1 * time.Hour,
			GraceWindow:     goauth.Duration(0),
		}),
		goauth.WithSecurity(sec),
		goauth.WithBrowser(goauth.BrowserConfig{AllowedOrigins: []string{"http://localhost:8080"}, Cookies: goauth.CookieConfig{Name: "goauth_session"}}),
		goauth.WithTwoFactor(twoFactor),
		goauth.WithRegistration(reg),

		goauth.WithMailer(mailer),
		goauth.WithSecret(goauth.Secret{Current: "0123456789abcdef0123456789abcdef"}),
		goauth.WithAudit(goauth.AuditConfig{Enabled: true}),
	)
	if err != nil {
		return nil, err
	}
	return goauth.New(context.Background(), cfg)
}

func openAuth2FA(t *testing.T, db *sql.DB, mailer port.Mailer, twoFactor goauth.TwoFactorConfig, reg goauth.RegistrationConfig) *goauth.Auth {
	t.Helper()
	migrateDB(t, db, testdb.Driver(db))
	a, err := newTestAuth2FA(db, mailer, twoFactor, reg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// wrongTwoFactorCode returns a 6-digit code guaranteed to differ from real,
// by rolling its first digit — cheaper than rejecting on collision.
func wrongTwoFactorCode(actualCode string) string {
	d := (actualCode[0] - '0' + 1) % 10
	return string(rune('0'+d)) + actualCode[1:]
}

// twoFactorEnabledInDB re-reads the persisted flag directly, rather than
// trusting an in-memory *domain.User, since the whole point of this check is
// to catch the column silently not being wired into the user queries.
func twoFactorEnabledInDB(t *testing.T, db *sql.DB, userID string) bool {
	t.Helper()
	var enabled bool
	if err := db.QueryRow(testdb.SQL(db, "SELECT two_factor_enabled FROM users WHERE id = ?"), userID).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	return enabled
}

// extractCodeAfter splits body at prefix and returns everything up to the next
// newline (or the rest of the string).
func extractCodeAfter(body, prefix string) string {
	i := strings.Index(body, prefix)
	if i < 0 {
		return ""
	}
	rest := body[i+len(prefix):]
	nl := strings.Index(rest, "\n")
	if nl < 0 {
		return strings.TrimSpace(rest)
	}
	return strings.TrimSpace(rest[:nl])
}

// extractTokenFromEmail parses the token query parameter from a URL in the email body.
func extractTokenFromEmail(body string) string {
	prefix := "token="
	i := strings.Index(body, prefix)
	if i < 0 {
		return ""
	}
	rest := body[i+len(prefix):]
	var sb strings.Builder
	for _, r := range rest {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			sb.WriteRune(r)
		} else {
			break
		}
	}
	return sb.String()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestMigrations_CreateTables(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	migrateDB(t, db, testdb.Driver(db))

	for _, name := range testdb.TableNames(testdb.Driver(db)) {
		var n int
		if err := db.QueryRow(testdb.SQL(db, testTableQuery(db)), name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("table %q not found", name)
		}
	}
}

func TestRegister_CreatesUserAndSession(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "alice@example.com",
		Password: validTestPassword(),
		Name:     "Alice",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if res.User == nil || res.User.Email != "alice@example.com" {
		t.Fatal("user not created correctly")
	}
	if res.Session == nil {
		t.Fatal("session not created")
	}
	if res.SessionToken == "" {
		t.Fatal("session token missing")
	}

	// Password is hashed, not plaintext
	var pwHash string
	if err := db.QueryRow(testdb.SQL(db, "SELECT password_hash FROM users WHERE id = ?"), res.User.ID).Scan(&pwHash); err != nil {
		t.Fatal(err)
	}
	if pwHash == "" || pwHash == validTestPassword() {
		t.Error("password not hashed")
	}

	// Session token_hash is SHA256 of raw token, not the raw value
	var tokHash string
	if err := db.QueryRow(testdb.SQL(db, "SELECT token_hash FROM sessions WHERE id = ?"), res.Session.ID).Scan(&tokHash); err != nil {
		t.Fatal(err)
	}
	if tokHash == res.SessionToken {
		t.Error("raw session token stored in DB")
	}
	if tokHash != sha256Hex(res.SessionToken) {
		t.Error("session token hash does not match SHA256(raw token)")
	}
}

func TestSession_ValidateAfterRegister(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "bob@example.com",
		Password: validTestPassword(),
		Name:     "Bob",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	user, session, aerr := a.Trusted().Auth.ValidateSession(ctx, res.SessionToken)
	if aerr != nil {
		t.Fatal(aerr)
	}
	if user.ID != res.User.ID {
		t.Error("ValidateSession returned wrong user")
	}
	if session.ID != res.Session.ID {
		t.Error("ValidateSession returned wrong session")
	}
}

func TestSession_RevokeInvalidates(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "carol@example.com",
		Password: validTestPassword(),
		Name:     "Carol",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	if aerr := a.Trusted().Auth.Logout(ctx, res.Session.ID); aerr != nil {
		t.Fatal(aerr)
	}

	_, _, aerr = a.Trusted().Auth.ValidateSession(ctx, res.SessionToken)
	if aerr == nil {
		t.Error("ValidateSession should fail after session revoked")
	}
}

func TestSession_RevokeByIDForUser_OwnershipAndMalformedID(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)

	ctx := context.Background()
	alice, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "alice@revoke.com",
		Password: validTestPassword(),
		Name:     "Alice",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	bob, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "bob@revoke.com",
		Password: validTestPassword(),
		Name:     "Bob",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	revoked, err := a.Trusted().Session.RevokeByIDForUser(ctx, api.RevokeSessionForUserInput{
		SessionID: "not-a-uuid",
		UserID:    alice.User.ID,
	})
	if err != nil {
		t.Fatalf("malformed id should not error: %v", err)
	}
	if revoked {
		t.Error("expected revoked=false for malformed id")
	}

	revoked, err = a.Trusted().Session.RevokeByIDForUser(ctx, api.RevokeSessionForUserInput{
		SessionID: alice.Session.ID,
		UserID:    bob.User.ID,
	})
	if err != nil {
		t.Fatalf("cross-user revoke should not error: %v", err)
	}
	if revoked {
		t.Error("expected revoked=false for another user's session")
	}

	_, _, aerr = a.Trusted().Auth.ValidateSession(ctx, alice.SessionToken)
	if aerr != nil {
		t.Error("alice session should still be valid")
	}

	revoked, err = a.Trusted().Session.RevokeByIDForUser(ctx, api.RevokeSessionForUserInput{
		SessionID: alice.Session.ID,
		UserID:    alice.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !revoked {
		t.Error("expected revoked=true when owner revokes")
	}
	_, _, aerr = a.Trusted().Auth.ValidateSession(ctx, alice.SessionToken)
	if aerr == nil {
		t.Error("alice session should be invalid after owner revoke")
	}
}

func TestSession_RevokeManyForUser_ScopingAndMalformedIDs(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)

	ctx := context.Background()
	alice, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "alice2@revoke.com",
		Password: validTestPassword(),
		Name:     "Alice",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	bob, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "bob2@revoke.com",
		Password: validTestPassword(),
		Name:     "Bob",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	n, err := a.Trusted().Session.RevokeManyForUser(ctx, api.RevokeSessionsForUserInput{
		SessionIDs: []string{bob.Session.ID, "not-a-uuid"},
		UserID:     alice.User.ID,
	})
	if err != nil {
		t.Fatalf("mixed revoke should not error: %v", err)
	}
	if n != 0 {
		t.Errorf("expected 0 revoked for bob's session + malformed id, got %d", n)
	}

	n, err = a.Trusted().Session.RevokeManyForUser(ctx, api.RevokeSessionsForUserInput{
		SessionIDs: []string{alice.Session.ID, "not-a-uuid"},
		UserID:     alice.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("expected 1 revoked, got %d", n)
	}

	_, _, aerr = a.Trusted().Auth.ValidateSession(ctx, alice.SessionToken)
	if aerr == nil {
		t.Error("alice session should be invalid after revoke")
	}
	_, _, aerr = a.Trusted().Auth.ValidateSession(ctx, bob.SessionToken)
	if aerr != nil {
		t.Error("bob session should still be valid")
	}
}

func TestPassword_ForgotAndReset(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)

	ctx := context.Background()

	// Register with an admin email so Login skips the email-verified check.
	var aerr error
	registered, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "admin@test.com",
		Password: validTestPassword(),
		Name:     "Admin",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	// Forgot password
	if aerr := a.Services().Password.ForgotPassword(ctx, api.ForgotPasswordInput{
		Email: "admin@test.com",
	}); aerr != nil {
		t.Fatal(aerr)
	}

	resetToken := mailer.waitForResetToken(t)
	if resetToken == "" {
		t.Fatal("could not extract reset token from email body")
	}

	// Verify raw token is NOT stored — only SHA256 hash
	var tokHash string
	if err := db.QueryRow(testdb.SQL(db, "SELECT token_hash FROM verification_tokens WHERE type = ?"), domain.TokenResetPass).Scan(&tokHash); err != nil {
		t.Fatal(err)
	}
	if tokHash == resetToken {
		t.Error("raw reset token stored in verification_tokens.token_hash")
	}
	if tokHash != sha256Hex(resetToken) {
		t.Error("reset token hash does not match SHA256(raw token)")
	}
	if _, err := db.Exec(testdb.SQL(db, "INSERT INTO verification_tokens (id, user_id, email, token_hash, type, expires_at) VALUES (?, ?, ?, ?, ?, ?)"),
		"00000000-0000-4000-8000-000000000020", registered.User.ID, registered.User.Email, "00000000-0000-4000-8000-000000000020-hash", domain.TokenTwoFactor, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	// Reset password
	if aerr := a.Services().Password.ResetPassword(ctx, api.ResetPasswordInput{
		Code:        resetToken,
		NewPassword: "NewP@sswd2",
	}); aerr != nil {
		t.Fatal(aerr)
	}

	// Token should be marked used
	var usedCount int
	if err := db.QueryRow(testdb.SQL(db, "SELECT COUNT(*) FROM verification_tokens WHERE type = ? AND used_at IS NOT NULL"), domain.TokenResetPass).Scan(&usedCount); err != nil {
		t.Fatal(err)
	}
	if usedCount != 1 {
		t.Error("reset token not marked as used")
	}
	var pending2FA int
	if err := db.QueryRow(testdb.SQL(db, "SELECT COUNT(*) FROM verification_tokens WHERE id = ?"), "00000000-0000-4000-8000-000000000020").Scan(&pending2FA); err != nil {
		t.Fatal(err)
	}
	if pending2FA != 0 {
		t.Fatal("password reset left a pending 2FA challenge")
	}

	// Login with new password succeeds
	if _, aerr = a.Services().Auth.Login(ctx, api.LoginInput{
		Email:    "admin@test.com",
		Password: "NewP@sswd2",
	}); aerr != nil {
		t.Fatalf("login with new password failed: %v", aerr)
	}

	// Login with old password fails
	if _, aerr = a.Services().Auth.Login(ctx, api.LoginInput{
		Email:    "admin@test.com",
		Password: validTestPassword(),
	}); aerr == nil {
		t.Error("expected error when logging in with old password")
	}
}

func TestInvite_CreateAndCompleteRegistration(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)

	ctx := context.Background()

	// Register an admin
	admin, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "admin@test.com",
		Password: validTestPassword(),
		Name:     "Admin",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	// App-wide invites are admin-only at the service layer, so promote first —
	// Register hands out the default "user" role.
	if _, err := db.Exec(testdb.SQL(db, "UPDATE users SET role = 'admin' WHERE id = ?"), admin.User.ID); err != nil {
		t.Fatal(err)
	}

	// Create invite
	invite, aerr := a.Services().AdminInvite.CreateInvite(ctx, api.CreateInviteInput{
		Email:   "invitee@example.com",
		AdminID: admin.User.ID,
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if invite == nil {
		t.Fatal("invite not created")
	}

	// RawCode must not be exposed in the response
	if invite.RawCode != "" {
		t.Error("invite.RawCode must be empty in response")
	}

	// DB stores hashed code, not raw
	var codeHash string
	if err := db.QueryRow(testdb.SQL(db, "SELECT code FROM invites WHERE id = ?"), invite.ID).Scan(&codeHash); err != nil {
		t.Fatal(err)
	}
	if codeHash == "" {
		t.Error("invite code hash should be stored")
	}

	// For registration completion, insert a known code hash directly
	// (CreateInvite no longer returns the raw code for security).
	knownRaw := "test-invite-code-12345"
	knownHash := sha256Hex(knownRaw)
	_, err := db.Exec(testdb.SQL(db, "UPDATE invites SET code = ? WHERE id = ?"), knownHash, invite.ID)
	if err != nil {
		t.Fatal(err)
	}

	// Complete registration
	regResult, aerr := a.Services().Invite.CompleteInviteRegistration(ctx, api.CompleteInviteRegistrationInput{
		Code:            knownRaw,
		Name:            "Invitee",
		Password:        "Inv@lidPwd1",
		ConfirmPassword: "Inv@lidPwd1",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if regResult.User == nil {
		t.Fatal("invitee user not created")
	}
	if regResult.User.Email != "invitee@example.com" {
		t.Errorf("invitee email = %q, want invitee@example.com", regResult.User.Email)
	}
	if !regResult.User.IsVerified {
		t.Error("invite-registered user should be auto-verified")
	}
	if regResult.Session == nil {
		t.Fatal("session not created for invitee")
	}
	if regResult.SessionToken == "" {
		t.Fatal("session token missing")
	}

	// Invite marked accepted
	var status string
	if err := db.QueryRow(testdb.SQL(db, "SELECT status FROM invites WHERE id = ?"), invite.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "accepted" {
		t.Errorf("invite status = %q, want accepted", status)
	}
}

// ---------------------------------------------------------------------------
// CheckSession / GetSession
// ---------------------------------------------------------------------------

func TestCheckSession_ValidToken(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "check@test.com",
		Password: validTestPassword(),
		Name:     "Check",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	if !validSession(a.Authenticate(ctx, res.SessionToken)) {
		t.Error("CheckSession returned false for a valid token")
	}
}

func TestCheckSession_InvalidToken(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	if validSession(a.Authenticate(context.Background(), "this-token-does-not-exist")) {
		t.Error("CheckSession returned true for an invalid token")
	}
}

func TestCheckSession_EmptyToken(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	if validSession(a.Authenticate(context.Background(), "")) {
		t.Error("CheckSession returned true for an empty token")
	}
}

func TestCheckSession_ExpiredSession(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	migrateDB(t, db, testdb.Driver(db))
	cfg, err := goauth.NewConfig(
		goauth.WithPasswordHashing(goauth.PasswordHashingConfig{BcryptCost: 4}),
		goauth.WithRegistration(goauth.RegistrationConfig{EmailPassword: true, AllowPublic: true}),
		goauth.WithApp(goauth.AppConfig{
			Name:    "TestApp",
			BaseURL: "http://localhost:8080",
			Database: goauth.DatabaseConfig{
				DB:     db,
				Driver: testAuthDriver(db),
			}, Environment: goauth.EnvironmentDev,
		}),
		goauth.WithSession(goauth.SessionConfig{
			TTL:             1 * time.Hour,
			IdleTTL:         1 * time.Hour,
			RefreshTokenTTL: 1 * time.Hour,
			TokenTTL:        1 * time.Hour,
		}),

		goauth.WithBrowser(goauth.BrowserConfig{AllowedOrigins: []string{"http://localhost:8080"}, Cookies: goauth.CookieConfig{Name: "goauth_session"}}), goauth.WithSecurity(goauth.SecurityConfig{
			AllowHTTPURLs: goauth.AllowPlaintextEmailLinks(),
		}),

		goauth.WithMailer(&testMailer{}),
		goauth.WithSecret(goauth.Secret{Current: "0123456789abcdef0123456789abcdef"}),
	)
	if err != nil {
		t.Fatal(err)
	}
	a, err := goauth.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "expire@test.com",
		Password: validTestPassword(),
		Name:     "Expire",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	// Set persisted expiry explicitly; this does not depend on storage precision.
	if _, err := db.Exec(testdb.SQL(db, "UPDATE sessions SET expires_at = ? WHERE id = ?"), time.Now().UTC().Add(-time.Hour), res.Session.ID); err != nil {
		t.Fatal(err)
	}

	if validSession(a.Authenticate(ctx, res.SessionToken)) {
		t.Error("CheckSession returned true for an expired token")
	}
}

func TestCheckSession_BannedUser(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "banned@test.com",
		Password: validTestPassword(),
		Name:     "Banned",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	// Promote a second user to admin so BanUser's actor authorization check
	// has someone to authorize.
	admin, aerr := a.Register(ctx, api.RegisterInput{
		Email: "banner-admin@test.com", Password: validTestPassword(), Name: "Admin",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if _, err := db.Exec(testdb.SQL(db, "UPDATE users SET role = 'admin' WHERE id = ?"), admin.User.ID); err != nil {
		t.Fatal(err)
	}

	// Ban the user via admin service
	if aerr := a.Services().Admin.BanUser(ctx, api.BanUserInput{UserID: res.User.ID, ActorID: admin.User.ID}); aerr != nil {
		t.Fatal(aerr)
	}

	if validSession(a.Authenticate(ctx, res.SessionToken)) {
		t.Error("CheckSession returned true for a banned user's session")
	}
}

func TestCheckSession_AfterLogout(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "logout@test.com",
		Password: validTestPassword(),
		Name:     "Logout",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	// Logout
	if aerr = a.Trusted().Auth.Logout(ctx, res.Session.ID); aerr != nil {
		t.Fatal(aerr)
	}

	if validSession(a.Authenticate(ctx, res.SessionToken)) {
		t.Error("CheckSession returned true after logout (session revoked)")
	}
}

func TestGetSession_ValidToken(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "getsession@test.com",
		Password: validTestPassword(),
		Name:     "GetSession",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	user, session, err := sessionOf(a.Authenticate(ctx, res.SessionToken))
	if err != nil {
		t.Fatalf("GetSession returned error: %v", err)
	}
	if user == nil {
		t.Fatal("GetSession returned nil user")
	}
	if user.ID != res.User.ID {
		t.Errorf("user.ID = %q, want %q", user.ID, res.User.ID)
	}
	if user.Email != "getsession@test.com" {
		t.Errorf("user.Email = %q, want getsession@test.com", user.Email)
	}
	if session == nil {
		t.Fatal("GetSession returned nil session")
	}
	if session.ID != res.Session.ID {
		t.Errorf("session.ID = %q, want %q", session.ID, res.Session.ID)
	}
	if session.IsRevoked {
		t.Error("session should not be revoked")
	}
}

func TestGetSession_InvalidToken(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	user, session, err := sessionOf(a.Authenticate(context.Background(), "invalid-token"))
	if err == nil {
		t.Fatal("expected error for invalid token, got nil")
	}
	if user != nil {
		t.Error("expected nil user for invalid token")
	}
	if session != nil {
		t.Error("expected nil session for invalid token")
	}
}

func TestGetSession_ExpiredToken(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	migrateDB(t, db, testdb.Driver(db))
	cfg, err := goauth.NewConfig(
		goauth.WithPasswordHashing(goauth.PasswordHashingConfig{BcryptCost: 4}),
		goauth.WithRegistration(goauth.RegistrationConfig{EmailPassword: true, AllowPublic: true}),
		goauth.WithApp(goauth.AppConfig{
			Name:    "TestApp",
			BaseURL: "http://localhost:8080",
			Database: goauth.DatabaseConfig{
				DB:     db,
				Driver: testAuthDriver(db),
			}, Environment: goauth.EnvironmentDev,
		}),
		goauth.WithSession(goauth.SessionConfig{
			TTL:             1 * time.Hour,
			IdleTTL:         1 * time.Hour,
			RefreshTokenTTL: 1 * time.Hour,
			TokenTTL:        1 * time.Hour,
		}),

		goauth.WithBrowser(goauth.BrowserConfig{AllowedOrigins: []string{"http://localhost:8080"}, Cookies: goauth.CookieConfig{Name: "goauth_session"}}), goauth.WithSecurity(goauth.SecurityConfig{
			AllowHTTPURLs: goauth.AllowPlaintextEmailLinks(),
		}),

		goauth.WithMailer(&testMailer{}),
		goauth.WithSecret(goauth.Secret{Current: "0123456789abcdef0123456789abcdef"}),
	)
	if err != nil {
		t.Fatal(err)
	}
	a, err := goauth.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "expire-get@test.com",
		Password: validTestPassword(),
		Name:     "ExpireGet",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	if _, err := db.Exec(testdb.SQL(db, "UPDATE sessions SET expires_at = ? WHERE id = ?"), time.Now().UTC().Add(-time.Hour), res.Session.ID); err != nil {
		t.Fatal(err)
	}

	user, session, err := sessionOf(a.Authenticate(ctx, res.SessionToken))
	if err == nil {
		t.Fatal("expected error for expired session, got nil")
	}
	if user != nil {
		t.Error("expected nil user for expired session")
	}
	if session != nil {
		t.Error("expected nil session for expired session")
	}
}

func TestGetSession_BannedUser(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "banned-get@test.com",
		Password: validTestPassword(),
		Name:     "BannedGet",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	// Promote a second user to admin so BanUser's actor authorization check
	// has someone to authorize.
	admin, aerr2 := a.Register(ctx, api.RegisterInput{
		Email: "banner-admin-get@test.com", Password: validTestPassword(), Name: "Admin",
	})
	if aerr2 != nil {
		t.Fatal(aerr2)
	}
	if _, err := db.Exec(testdb.SQL(db, "UPDATE users SET role = 'admin' WHERE id = ?"), admin.User.ID); err != nil {
		t.Fatal(err)
	}

	// Ban the user
	if aerr = a.Services().Admin.BanUser(ctx, api.BanUserInput{UserID: res.User.ID, ActorID: admin.User.ID}); aerr != nil {
		t.Fatal(aerr)
	}

	user, session, err := sessionOf(a.Authenticate(ctx, res.SessionToken))
	if err == nil {
		t.Fatal("expected error for banned user's session, got nil")
	}
	if user != nil {
		t.Error("expected nil user for banned user")
	}
	if session != nil {
		t.Error("expected nil session for banned user")
		_ = session
	}
}

func TestGetSession_ReturnsFullUserWithRole(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "role-check@test.com",
		Password: validTestPassword(),
		Name:     "RoleCheck",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	user, session, err := sessionOf(a.Authenticate(ctx, res.SessionToken))
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if user.Role != "user" {
		t.Errorf("user.Role = %q, want user", user.Role)
	}
	if user.ID == "" {
		t.Error("user.ID is empty")
	}
	if user.Email != "role-check@test.com" {
		t.Errorf("user.Email = %q, want role-check@test.com", user.Email)
	}
	if user.Name != "RoleCheck" {
		t.Errorf("user.Name = %q, want RoleCheck", user.Name)
	}
	if session.UserID != user.ID {
		t.Errorf("session.UserID = %q, want %q", session.UserID, user.ID)
	}
}

func TestGetSession_AfterLogoutReturnsError(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "revoked-get@test.com",
		Password: validTestPassword(),
		Name:     "RevokedGet",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	// Logout (revokes session)
	if aerr = a.Trusted().Auth.Logout(ctx, res.Session.ID); aerr != nil {
		t.Fatal(aerr)
	}

	user, session, err := sessionOf(a.Authenticate(ctx, res.SessionToken))
	if err == nil {
		t.Fatal("expected error for revoked session, got nil")
	}
	if user != nil {
		t.Error("expected nil user for revoked session, got non-nil")
	}
	if session != nil {
		t.Error("expected nil session for revoked session, got non-nil")
	}
}

func TestRefreshToken_E2E(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)

	ctx := context.Background()

	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "grace@example.com",
		Password: validTestPassword(),
		Name:     "Grace",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if res.RefreshToken == "" {
		t.Fatal("expected refresh token after register")
	}

	// First refresh: should succeed and return new tokens
	refreshResult, err := a.Services().Session.RefreshSession(ctx, res.RefreshToken)
	if err != nil {
		t.Fatalf("first refresh failed: %v", err)
	}
	session2 := refreshResult.Session
	rawToken2 := refreshResult.SessionToken
	refresh2 := refreshResult.RefreshToken
	if session2 == nil {
		t.Fatal("expected session after refresh")
	}
	if rawToken2 == "" {
		t.Fatal("expected new session token after refresh")
	}
	if refresh2 == "" {
		t.Fatal("expected new refresh token after refresh")
	}
	if refresh2 == res.RefreshToken {
		t.Error("refresh token should be rotated")
	}
	if rawToken2 == res.SessionToken {
		t.Error("session token should be rotated")
	}

	// New session token should validate BEFORE reuse test (which revokes the session)
	user, session, aerr := a.Trusted().Auth.ValidateSession(ctx, rawToken2)
	if aerr != nil {
		t.Fatalf("new session token should validate: %v", aerr)
	}
	if user == nil || user.ID != session2.UserID {
		t.Error("ValidateSession returned wrong user")
	}
	if session == nil || session.ID != session2.ID {
		t.Error("ValidateSession returned wrong session")
	}

	// Refresh token hash should be SHA256 of raw refresh token (not stored in plaintext)
	var storedHash string
	if err := db.QueryRow(testdb.SQL(db, "SELECT refresh_token_hash FROM sessions WHERE id = ?"), session2.ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash == refresh2 {
		t.Error("raw refresh token stored in database")
	}
	if storedHash != sha256Hex(refresh2) {
		t.Error("refresh_token_hash does not match SHA256(raw refresh token)")
	}

	// Old refresh token should be dead (reuse detection)
	_, err = a.Services().Session.RefreshSession(ctx, res.RefreshToken)
	if err == nil {
		t.Fatal("expected error when reusing old refresh token")
	}
	ae, ok := err.(*domain.AuthError)
	if !ok {
		t.Fatalf("expected *domain.AuthError, got %T", err)
	}
	if ae.Code != domain.ErrSessionRevoked.Code {
		t.Errorf("expected ErrSessionRevoked, got %v", ae.Code)
	}

	// After reuse detection, the session should be revoked
	_, _, aerr = a.Trusted().Auth.ValidateSession(ctx, rawToken2)
	if aerr == nil {
		t.Fatal("expected session to be revoked after reuse detection")
	}

	// New refresh token (refresh2) should also be dead (session revoked)
	_, err = a.Services().Session.RefreshSession(ctx, refresh2)
	if err == nil {
		t.Fatal("expected error when using new refresh token after session revocation")
	}
}

// TestAuditLogList_HandlesNullJSONColumns is a regression test for a bug where
// the SQLite driver returned SQL NULL for parsed_ua / metadata and scanning
// them into json.RawMessage failed, making every admin audit-log listing 500.
func TestAuditLogList_HandlesNullJSONColumns(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "audit@example.com",
		Password: validTestPassword(),
		Name:     "Audit",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if res.User == nil {
		t.Fatal("user not created")
	}

	// Both a user-agent-carrying event (login) and one with neither parsed_ua
	// nor metadata (admin-created user) exercise the NULL scan path.
	if _, aerr := a.Login(ctx, api.LoginInput{
		Email:     "audit@example.com",
		Password:  validTestPassword(),
		UserAgent: "TestAgent/1.0",
	}); aerr != nil {
		t.Fatal(aerr)
	}

	var events []api.AuditLogEntry
	var err error
	deadline := time.Now().Add(5 * time.Second)
	for {
		events, err = a.Trusted().AuditLog.List(ctx, api.ListAuditLogsInput{Limit: 50})
		if err != nil {
			t.Fatalf("audit log list must not fail on NULL json columns: %v", err)
		}
		if len(events) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(events) == 0 {
		t.Fatal("expected audit events to be recorded")
	}
	// Get must also survive NULL columns.
	for _, e := range events {
		got, err := a.Trusted().AuditLog.Get(ctx, e.ID)
		if err != nil {
			t.Fatalf("audit log get by id %s failed: %v", e.ID, err)
		}
		if got == nil {
			t.Fatalf("audit log %s not found", e.ID)
		}
	}

	// Regression: the search filter referenced the same placeholder twice but
	// bound a single argument, which failed on ?-placeholder drivers.
	search := "TestAgent"
	searched, err := a.Trusted().AuditLog.List(ctx, api.ListAuditLogsInput{Limit: 50, Search: &search})
	if err != nil {
		t.Fatalf("search filter must not fail: %v", err)
	}
	if len(searched) == 0 {
		deadline = time.Now().Add(5 * time.Second)
		for len(searched) == 0 && !time.Now().After(deadline) {
			time.Sleep(50 * time.Millisecond)
			searched, err = a.Trusted().AuditLog.List(ctx, api.ListAuditLogsInput{Limit: 50, Search: &search})
			if err != nil {
				t.Fatalf("search filter must not fail: %v", err)
			}
		}
	}
	if len(searched) == 0 {
		t.Fatal("expected audit events matching search to be returned")
	}

	// Regression: event-type filter must bind correctly.
	loginType := "login.success"
	typed, err := a.Trusted().AuditLog.List(ctx, api.ListAuditLogsInput{Limit: 50, EventTypes: []string{loginType}})
	if err != nil {
		t.Fatalf("event-type filter must not fail: %v", err)
	}
	if len(typed) == 0 {
		deadline = time.Now().Add(5 * time.Second)
		for len(typed) == 0 && !time.Now().After(deadline) {
			time.Sleep(50 * time.Millisecond)
			typed, err = a.Trusted().AuditLog.List(ctx, api.ListAuditLogsInput{Limit: 50, EventTypes: []string{loginType}})
			if err != nil {
				t.Fatalf("event-type filter must not fail: %v", err)
			}
		}
	}
	if len(typed) == 0 {
		rows, err := db.Query(testdb.SQL(db, "SELECT event_type, user_agent FROM audit_log"))
		if err != nil {
			t.Fatalf("read stored audit events: %v", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var et, ua string
			if err := rows.Scan(&et, &ua); err != nil {
				t.Fatalf("scan stored audit event: %v", err)
			}
			t.Logf("stored event: type=%s ua=%q", et, ua)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("iterate stored audit events: %v", err)
		}
		t.Fatal("expected login.success audit events to be returned")
	}

	// Count and CountByDay apply the same filters, ignoring pagination.
	count, err := a.Trusted().AuditLog.Count(ctx, api.ListAuditLogsInput{EventTypes: []string{loginType}, Limit: 1})
	if err != nil || count < len(typed) {
		t.Fatalf("Count = %d, %v; want at least the %d listed", count, err, len(typed))
	}
	days, err := a.Trusted().AuditLog.CountByDay(ctx, api.ListAuditLogsInput{EventTypes: []string{loginType}})
	if err != nil {
		t.Fatalf("CountByDay: %v", err)
	}
	perDay := 0
	for _, day := range days {
		perDay += day.Count
	}
	if perDay != count {
		t.Fatalf("CountByDay total = %d, want Count %d", perDay, count)
	}
	if _, err := a.Trusted().AuditLog.Get(ctx, "00000000-0000-4000-8000-000000000000"); !errors.Is(err, domain.ErrAuditLogNotFound) {
		t.Fatalf("Get of a missing entry: err = %v, want domain.ErrAuditLogNotFound", err)
	}
}

func TestPublicServicesAndHandlerLookup(t *testing.T) {
	db, cleanup := newTestDB(t)
	defer cleanup()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	services := a.Services()
	if services.Auth == nil {
		t.Fatal("auth service was not configured")
	}
	services.Auth = nil
	if a.Services().Auth == nil {
		t.Fatal("reassigning a returned service field changed Auth wiring")
	}
	if h, ok := a.Handler("POST /auth/login"); !ok || h == nil {
		t.Fatal("enabled login handler is unavailable")
	}
	if h, ok := a.Handler("GET /not-a-route"); ok || h != nil {
		t.Fatal("unknown route returned a handler")
	}
}

// TestMount_BakesInCORS verifies Mount wires the CORS middleware into every
// mounted handler so consumers don't need to wrap the mux with a.CORS
// themselves.
func TestMount_BakesInCORS(t *testing.T) {
	db, cleanup := newTestDB(t)
	defer cleanup()
	a := openAuth(t, db, &testMailer{})

	mux := http.NewServeMux()
	if err := a.Mount(mux); err != nil {
		t.Fatal(err)
	}

	// A real request from an allowed origin must carry CORS response headers.
	req := httptest.NewRequest("GET", "/auth/me", nil)
	req.Header.Set("Origin", "http://localhost:8080")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:8080" {
		t.Errorf("expected Access-Control-Allow-Origin http://localhost:8080, got %q", got)
	}
	varySet := false
	for _, v := range rec.Header().Values("Vary") {
		if v == "Origin" {
			varySet = true
		}
	}
	if !varySet {
		t.Errorf("expected Vary: Origin on origin-echoed response, got %v", rec.Header().Values("Vary"))
	}

	// Preflight OPTIONS must short-circuit at the CORS layer with 204, before
	// any rate-limit accounting or handler runs.
	pre := httptest.NewRequest("OPTIONS", "/auth/login", nil)
	pre.Header.Set("Origin", "http://localhost:8080")
	pre.Header.Set("Access-Control-Request-Method", "POST")
	preRec := httptest.NewRecorder()
	mux.ServeHTTP(preRec, pre)

	if preRec.Code != http.StatusNoContent {
		t.Errorf("expected 204 preflight, got %d", preRec.Code)
	}
	if got := preRec.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:8080" {
		t.Errorf("expected preflight Access-Control-Allow-Origin, got %q", got)
	}

	// Preflight to a path go-auth does not own must still 404 and must NOT be
	// answered by the CORS layer — OPTIONS is registered 1:1 with real routes,
	// never a catch-all. (The same would hold for a consumer's own routes on a
	// shared mux.)
	unknown := httptest.NewRequest("OPTIONS", "/auth/does-not-exist", nil)
	unknown.Header.Set("Origin", "http://localhost:8080")
	unknown.Header.Set("Access-Control-Request-Method", "POST")
	unknownRec := httptest.NewRecorder()
	mux.ServeHTTP(unknownRec, unknown)

	if unknownRec.Code != http.StatusNotFound {
		t.Errorf("expected 404 for OPTIONS on unregistered path, got %d", unknownRec.Code)
	}
	if got := unknownRec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("expected no CORS header for unregistered path, got %q", got)
	}
}

// ---------------------------------------------------------------------------
// Two-factor authentication
// ---------------------------------------------------------------------------

func TestTwoFactor_VerifyThenEnable_LaterLoginRequiresTwoFactor(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth2FA(t, db, mailer, goauth.TwoFactorConfig{}, goauth.RegistrationConfig{
		RequireEmailVerification: true,
	})
	defer closeAuth(t, a)
	ctx := context.Background()

	reg, aerr := a.Services().Auth.Register(ctx, api.RegisterInput{
		Email:    "dana@example.com",
		Password: validTestPassword(),
		Name:     "Dana",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if !reg.RequiresVerification {
		t.Fatal("expected registration to require email verification")
	}

	code := extractCodeAfter(mailer.lastBody(), "Your code: ")
	if code == "" {
		t.Fatal("could not extract verification code")
	}
	user, aerr := a.Services().Verify.VerifyEmail(ctx, code)
	if aerr != nil {
		t.Fatal(aerr)
	}

	if aerr := a.Trusted().TwoFactor.Enable(ctx, api.EnableTwoFactorInput{
		UserID:            user.ID,
		Password:          validTestPassword(),
		KeepOtherSessions: true,
		CallerSessionID:   "",
	}); aerr != nil {
		t.Fatal(aerr)
	}

	login, aerr := a.Services().Auth.Login(ctx, api.LoginInput{
		Email:    "dana@example.com",
		Password: validTestPassword(),
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if !login.RequiresTwoFactor {
		t.Fatal("expected login to require two-factor after Enable")
	}
	if login.Session != nil {
		t.Error("gated login must not issue a session")
	}

	twoFACode := extractCodeAfter(mailer.lastBody(), "Your code: ")
	if twoFACode == "" {
		t.Fatal("could not extract 2fa code")
	}
	verifyResult, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
		ChallengeID:  login.TwoFactorChallenge,
		BindingToken: login.BindingToken(),
		Code:         twoFACode,
		IP:           "127.0.0.1",
		UserAgent:    "test-agent",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if verifyResult.User.ID != user.ID {
		t.Error("verify returned wrong user")
	}
	if verifyResult.Session == nil {
		t.Fatal("expected a session after successful 2fa verify")
	}
}

func TestTwoFactor_RegisterWithRequireEmail2FA_ChallengeThenVerify(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth2FA(t, db, mailer, goauth.TwoFactorConfig{RequireEmail2FA: true}, goauth.RegistrationConfig{})
	defer closeAuth(t, a)
	ctx := context.Background()

	reg, aerr := a.Services().Auth.Register(ctx, api.RegisterInput{
		Email:    "erin@example.com",
		Password: validTestPassword(),
		Name:     "Erin",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if !reg.RequiresTwoFactor {
		t.Fatal("expected registration to require two-factor under RequireEmail2FA")
	}
	if reg.Session != nil {
		t.Error("gated registration must not issue a session")
	}

	code := extractCodeAfter(mailer.lastBody(), "Your code: ")
	if code == "" {
		t.Fatal("could not extract 2fa code")
	}
	verifyResult, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
		ChallengeID:  reg.TwoFactorChallenge,
		BindingToken: reg.BindingToken(),
		Code:         code,
		IP:           "127.0.0.1",
		UserAgent:    "test-agent",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if verifyResult.User.Email != "erin@example.com" {
		t.Errorf("verify returned wrong user: %s", verifyResult.User.Email)
	}
	if verifyResult.Session == nil {
		t.Fatal("expected a session after successful 2fa verify")
	}
}

func TestTwoFactor_EnableDisable_PersistsToDB(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)
	ctx := context.Background()

	reg, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "frank@example.com",
		Password: validTestPassword(),
		Name:     "Frank",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	if twoFactorEnabledInDB(t, db, reg.User.ID) {
		t.Fatal("2fa should start disabled")
	}

	if aerr := a.Trusted().TwoFactor.Enable(ctx, api.EnableTwoFactorInput{
		UserID:            reg.User.ID,
		Password:          validTestPassword(),
		KeepOtherSessions: true,
		CallerSessionID:   "",
	}); aerr != nil {
		t.Fatal(aerr)
	}
	if !twoFactorEnabledInDB(t, db, reg.User.ID) {
		t.Error("Enable did not persist two_factor_enabled=true")
	}

	if aerr := a.Trusted().TwoFactor.Disable(ctx, api.DisableTwoFactorInput{
		UserID:   reg.User.ID,
		Password: validTestPassword(),
	}); aerr != nil {
		t.Fatal(aerr)
	}
	if twoFactorEnabledInDB(t, db, reg.User.ID) {
		t.Error("Disable did not persist two_factor_enabled=false")
	}
}

func TestTwoFactor_AttemptCap_ResendFails_FreshLoginIssuesNewCode(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)
	ctx := context.Background()

	reg, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "grace@example.com",
		Password: validTestPassword(),
		Name:     "Grace",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if aerr := a.Trusted().TwoFactor.Enable(ctx, api.EnableTwoFactorInput{
		UserID:            reg.User.ID,
		Password:          validTestPassword(),
		KeepOtherSessions: true,
		CallerSessionID:   "",
	}); aerr != nil {
		t.Fatal(aerr)
	}

	login, aerr := a.Services().Auth.Login(ctx, api.LoginInput{Email: "grace@example.com", Password: validTestPassword()})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if !login.RequiresTwoFactor {
		t.Fatal("expected login to require two-factor")
	}
	realCode := extractCodeAfter(mailer.lastBody(), "Your code: ")
	wrong := wrongTwoFactorCode(realCode)

	for i := 0; i < 5; i++ {
		if _, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
			ChallengeID:  login.TwoFactorChallenge,
			BindingToken: login.BindingToken(),
			Code:         wrong,
			IP:           "127.0.0.1",
			UserAgent:    "test-agent",
		}); aerr == nil {
			t.Fatalf("wrong guess %d unexpectedly succeeded", i+1)
		}
	}

	// The cap is real: even the correct code is now rejected.
	if _, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
		ChallengeID:  login.TwoFactorChallenge,
		BindingToken: login.BindingToken(),
		Code:         realCode,
		IP:           "127.0.0.1",
		UserAgent:    "test-agent",
	}); aerr == nil {
		t.Fatal("expected correct code to be rejected once the lineage is capped")
	}

	// Resend on a capped lineage does not hand out a fresh guess budget.
	if _, aerr := a.Services().TwoFactor.Resend(ctx, api.ResendTwoFactorInput{
		ChallengeID:  login.TwoFactorChallenge,
		BindingToken: login.BindingToken(),
	}); aerr == nil {
		t.Fatal("expected Resend to fail on a capped lineage")
	}

	// A fresh Login still works — Challenge replaces the dead lineage rather
	// than refusing (see TwoFactorService.Challenge).
	login2, aerr := a.Services().Auth.Login(ctx, api.LoginInput{Email: "grace@example.com", Password: validTestPassword()})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if !login2.RequiresTwoFactor {
		t.Fatal("expected second login to require two-factor")
	}
	if login2.TwoFactorChallenge == login.TwoFactorChallenge {
		t.Fatal("expected a new challenge lineage, got the same capped one")
	}
	newCode := extractCodeAfter(mailer.lastBody(), "Your code: ")
	if newCode == "" {
		t.Fatal("could not extract new 2fa code")
	}
	if _, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
		ChallengeID:  login2.TwoFactorChallenge,
		BindingToken: login2.BindingToken(),
		Code:         newCode,
		IP:           "127.0.0.1",
		UserAgent:    "test-agent",
	}); aerr != nil {
		t.Fatalf("verify on fresh lineage should succeed: %v", aerr)
	}
}

// TestTwoFactor_NoAccountLevelRefusal_AcrossManyLineages pins the current,
// deliberate design: Challenge never refuses on a capped lineage, it replaces
// it. An attacker or a very unlucky user can rack up failures across many
// lineages and every Login still returns a fresh challenge rather than an
// account-level lockout. The per-lineage cap bounds one browser's guesses;
// it is explicitly not an account-wide brute-force control (see
// docs/security.mdx and the comment on TwoFactorService.Challenge).
func TestTwoFactor_NoAccountLevelRefusal_AcrossManyLineages(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)
	ctx := context.Background()

	reg, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "henry@example.com",
		Password: validTestPassword(),
		Name:     "Henry",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if aerr := a.Trusted().TwoFactor.Enable(ctx, api.EnableTwoFactorInput{
		UserID:            reg.User.ID,
		Password:          validTestPassword(),
		KeepOtherSessions: true,
		CallerSessionID:   "",
	}); aerr != nil {
		t.Fatal(aerr)
	}

	const lineages = 8 // 8 * 5 = 40 recorded failures
	var lastChallenge string
	for i := 0; i < lineages; i++ {
		login, aerr := a.Services().Auth.Login(ctx, api.LoginInput{Email: "henry@example.com", Password: validTestPassword()})
		if aerr != nil {
			t.Fatalf("login %d: expected a fresh challenge, not an account-level refusal: %v", i, aerr)
		}
		if !login.RequiresTwoFactor {
			t.Fatalf("login %d: expected two-factor to still be required", i)
		}
		if login.TwoFactorChallenge == lastChallenge {
			t.Fatalf("login %d: expected a fresh lineage, reused the capped one", i)
		}
		lastChallenge = login.TwoFactorChallenge

		realCode := extractCodeAfter(mailer.lastBody(), "Your code: ")
		wrong := wrongTwoFactorCode(realCode)
		for j := 0; j < 5; j++ {
			if _, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
				ChallengeID:  login.TwoFactorChallenge,
				BindingToken: login.BindingToken(),
				Code:         wrong,
				IP:           "127.0.0.1",
				UserAgent:    "test-agent",
			}); aerr == nil {
				t.Fatalf("login %d guess %d: wrong code unexpectedly succeeded", i, j)
			}
		}
	}
}

func TestTwoFactor_ResendCeiling(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)
	ctx := context.Background()

	reg, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "ivy@example.com",
		Password: validTestPassword(),
		Name:     "Ivy",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if aerr := a.Trusted().TwoFactor.Enable(ctx, api.EnableTwoFactorInput{
		UserID:            reg.User.ID,
		Password:          validTestPassword(),
		KeepOtherSessions: true,
		CallerSessionID:   "",
	}); aerr != nil {
		t.Fatal(aerr)
	}
	login, aerr := a.Services().Auth.Login(ctx, api.LoginInput{Email: "ivy@example.com", Password: validTestPassword()})
	if aerr != nil {
		t.Fatal(aerr)
	}

	for i := 0; i < 3; i++ {
		if _, aerr := a.Services().TwoFactor.Resend(ctx, api.ResendTwoFactorInput{
			ChallengeID:  login.TwoFactorChallenge,
			BindingToken: login.BindingToken(),
		}); aerr != nil {
			t.Fatalf("resend %d should succeed: %v", i+1, aerr)
		}
	}
	if _, aerr := a.Services().TwoFactor.Resend(ctx, api.ResendTwoFactorInput{
		ChallengeID:  login.TwoFactorChallenge,
		BindingToken: login.BindingToken(),
	}); aerr == nil {
		t.Fatal("expected the 4th resend to fail")
	}
}

func TestTwoFactor_ConcurrentGuesses_NeverExceedCap(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)
	ctx := context.Background()

	reg, aerr := a.Register(ctx, api.RegisterInput{
		Email:    "jack@example.com",
		Password: validTestPassword(),
		Name:     "Jack",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if aerr := a.Trusted().TwoFactor.Enable(ctx, api.EnableTwoFactorInput{
		UserID:            reg.User.ID,
		Password:          validTestPassword(),
		KeepOtherSessions: true,
		CallerSessionID:   "",
	}); aerr != nil {
		t.Fatal(aerr)
	}
	login, aerr := a.Services().Auth.Login(ctx, api.LoginInput{Email: "jack@example.com", Password: validTestPassword()})
	if aerr != nil {
		t.Fatal(aerr)
	}
	realCode := extractCodeAfter(mailer.lastBody(), "Your code: ")
	wrong := wrongTwoFactorCode(realCode)

	var wg sync.WaitGroup
	var succeeded int32
	n := 20
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
				ChallengeID:  login.TwoFactorChallenge,
				BindingToken: login.BindingToken(),
				Code:         wrong,
				IP:           "127.0.0.1",
				UserAgent:    "test-agent",
			})
			if aerr == nil {
				atomic.AddInt32(&succeeded, 1)
			}
		}()
	}
	wg.Wait()

	if succeeded != 0 {
		t.Errorf("expected every wrong guess to fail, got %d successes", succeeded)
	}

	var attempts int
	if err := db.QueryRow(testdb.SQL(db, "SELECT attempts FROM verification_tokens WHERE id = ?"), login.TwoFactorChallenge).Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	if attempts != 5 {
		t.Errorf("expected exactly 5 recorded attempts after a %d-request concurrent burst, got %d", n, attempts)
	}
}

// TestRegister_ConcurrentSameEmail_OneWinsOneGetsEmailAlreadyExists exercises
// the race that motivated sqlstore's unique-constraint translation
// (storage.ErrDuplicateKey -> domain.ErrEmailAlreadyExists): two requests for
// the same email both pass the GetByEmail existence check before either
// Create lands. Before that translation existed, the loser of the race got
// a generic 500 internal_error instead of the correct 409
// email_already_exists — this asserts the fix against the real SQLite
// repository, not a mock.
func TestRegister_ConcurrentSameEmail_OneWinsOneGetsEmailAlreadyExists(t *testing.T) {
	const n = 10
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	// Exercise the database uniqueness race without the independent hashing
	// capacity limit rejecting requests before they reach the repository.
	a := openAuth(t, db, mailer, goauth.WithPasswordHashing(goauth.PasswordHashingConfig{
		BcryptCost: 4, Concurrency: n,
	}))
	defer closeAuth(t, a)
	ctx := context.Background()

	var wg sync.WaitGroup
	var succeeded, duplicates, other int32
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := a.Register(ctx, api.RegisterInput{
				Email:    "race@example.com",
				Password: validTestPassword(),
				Name:     "Race Condition",
			})
			switch {
			case err == nil:
				atomic.AddInt32(&succeeded, 1)
			case errors.Is(err, domain.ErrEmailAlreadyExists):
				atomic.AddInt32(&duplicates, 1)
			default:
				t.Errorf("unexpected error: %v", err)
				atomic.AddInt32(&other, 1)
			}
		}()
	}
	wg.Wait()

	if succeeded != 1 {
		t.Errorf("expected exactly 1 successful registration out of %d concurrent attempts, got %d", n, succeeded)
	}
	if duplicates != int32(n)-1 {
		t.Errorf("expected %d losers to get email_already_exists, got %d (other=%d)", n-1, duplicates, other)
	}
	if other != 0 {
		t.Errorf("expected zero unexpected errors, got %d", other)
	}
}

func TestTwoFactor_ChallengeBinding_RequiredByDefault(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)
	ctx := context.Background()

	regA, aerr := a.Register(ctx, api.RegisterInput{Email: "kate@example.com", Password: validTestPassword(), Name: "Kate"})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if aerr := a.Trusted().TwoFactor.Enable(ctx, api.EnableTwoFactorInput{
		UserID:            regA.User.ID,
		Password:          validTestPassword(),
		KeepOtherSessions: true,
		CallerSessionID:   "",
	}); aerr != nil {
		t.Fatal(aerr)
	}
	regB, aerr := a.Register(ctx, api.RegisterInput{Email: "leo@example.com", Password: validTestPassword(), Name: "Leo"})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if aerr := a.Trusted().TwoFactor.Enable(ctx, api.EnableTwoFactorInput{
		UserID:            regB.User.ID,
		Password:          validTestPassword(),
		KeepOtherSessions: true,
		CallerSessionID:   "",
	}); aerr != nil {
		t.Fatal(aerr)
	}

	loginA, aerr := a.Services().Auth.Login(ctx, api.LoginInput{Email: "kate@example.com", Password: validTestPassword()})
	if aerr != nil {
		t.Fatal(aerr)
	}
	codeA := extractCodeAfter(mailer.lastBody(), "Your code: ")

	loginB, aerr := a.Services().Auth.Login(ctx, api.LoginInput{Email: "leo@example.com", Password: validTestPassword()})
	if aerr != nil {
		t.Fatal(aerr)
	}

	if loginA.BindingToken() == "" {
		t.Fatal("expected a non-empty binding token when binding is enabled")
	}

	// Missing binding cookie.
	if _, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
		ChallengeID:  loginA.TwoFactorChallenge,
		BindingToken: "",
		Code:         codeA,
		IP:           "127.0.0.1",
		UserAgent:    "test-agent",
	}); aerr == nil {
		t.Fatal("expected verify to fail with a missing binding token")
	}
	// Binding token from a different challenge.
	if _, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
		ChallengeID:  loginA.TwoFactorChallenge,
		BindingToken: loginB.BindingToken(),
		Code:         codeA,
		IP:           "127.0.0.1",
		UserAgent:    "test-agent",
	}); aerr == nil {
		t.Fatal("expected verify to fail with a mismatched binding token")
	}
	// The correct binding token still works.
	if _, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
		ChallengeID:  loginA.TwoFactorChallenge,
		BindingToken: loginA.BindingToken(),
		Code:         codeA,
		IP:           "127.0.0.1",
		UserAgent:    "test-agent",
	}); aerr != nil {
		t.Fatalf("expected verify to succeed with the matching binding token: %v", aerr)
	}
}

func TestTwoFactor_ChallengeBinding_CannotBeDisabled(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth2FA(t, db, mailer, goauth.TwoFactorConfig{}, goauth.RegistrationConfig{})
	defer closeAuth(t, a)
	ctx := context.Background()

	reg, aerr := a.Services().Auth.Register(ctx, api.RegisterInput{Email: "mona@example.com", Password: validTestPassword(), Name: "Mona"})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if aerr := a.Trusted().TwoFactor.Enable(ctx, api.EnableTwoFactorInput{
		UserID:            reg.User.ID,
		Password:          validTestPassword(),
		KeepOtherSessions: true,
		CallerSessionID:   "",
	}); aerr != nil {
		t.Fatal(aerr)
	}
	login, aerr := a.Services().Auth.Login(ctx, api.LoginInput{Email: "mona@example.com", Password: validTestPassword()})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if login.BindingToken() == "" {
		t.Error("expected mandatory browser binding")
	}
	code := extractCodeAfter(mailer.lastBody(), "Your code: ")
	if _, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
		ChallengeID:  login.TwoFactorChallenge,
		BindingToken: "",
		Code:         code,
		IP:           "127.0.0.1",
		UserAgent:    "test-agent",
	}); aerr == nil {
		t.Fatal("verification must reject a missing binding token")
	}
}

func TestTwoFactor_DefaultTwoFactorEnabled_GatedUntilDisabled(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth2FA(t, db, mailer, goauth.TwoFactorConfig{DefaultEnabled: true}, goauth.RegistrationConfig{})
	defer closeAuth(t, a)
	ctx := context.Background()

	reg, aerr := a.Services().Auth.Register(ctx, api.RegisterInput{Email: "nina@example.com", Password: validTestPassword(), Name: "Nina"})
	if aerr != nil {
		t.Fatal(aerr)
	}
	// Register itself does not gate — only RequireEmail2FA gates registration
	// (see the "deliberate exception" note on AuthService.Register).
	if reg.RequiresTwoFactor {
		t.Fatal("registration should not gate on DefaultTwoFactorEnabled alone")
	}
	if reg.Session == nil {
		t.Fatal("expected registration to issue a session directly")
	}
	if !twoFactorEnabledInDB(t, db, reg.User.ID) {
		t.Fatal("expected the new user to be seeded with two_factor_enabled=true")
	}

	login, aerr := a.Services().Auth.Login(ctx, api.LoginInput{Email: "nina@example.com", Password: validTestPassword()})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if !login.RequiresTwoFactor {
		t.Fatal("expected the next login to require two-factor")
	}
	code := extractCodeAfter(mailer.lastBody(), "Your code: ")
	verifyResult, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
		ChallengeID:  login.TwoFactorChallenge,
		BindingToken: login.BindingToken(),
		Code:         code,
		IP:           "127.0.0.1",
		UserAgent:    "test-agent",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	user := verifyResult.User

	if aerr := a.Trusted().TwoFactor.Disable(ctx, api.DisableTwoFactorInput{
		UserID:   user.ID,
		Password: validTestPassword(),
	}); aerr != nil {
		t.Fatal(aerr)
	}

	login2, aerr := a.Services().Auth.Login(ctx, api.LoginInput{Email: "nina@example.com", Password: validTestPassword()})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if login2.RequiresTwoFactor {
		t.Fatal("expected login to no longer require two-factor after Disable")
	}
	if login2.Session == nil {
		t.Fatal("expected an ungated login to issue a session")
	}
}

func TestTwoFactor_RequireEmail2FA_GatesAdminLoginAndInvite(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth2FA(t, db, mailer, goauth.TwoFactorConfig{RequireEmail2FA: true}, goauth.RegistrationConfig{})
	defer closeAuth(t, a)
	ctx := context.Background()

	// Register (also gated under RequireEmail2FA), verify, then promote to
	// admin directly so AdminLogin can be exercised in isolation.
	reg, aerr := a.Services().Auth.Register(ctx, api.RegisterInput{Email: "oscar@example.com", Password: validTestPassword(), Name: "Oscar"})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if !reg.RequiresTwoFactor {
		t.Fatal("expected registration to require two-factor under RequireEmail2FA")
	}
	code := extractCodeAfter(mailer.lastBody(), "Your code: ")
	verifyResult, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
		ChallengeID:  reg.TwoFactorChallenge,
		BindingToken: reg.BindingToken(),
		Code:         code,
		IP:           "127.0.0.1",
		UserAgent:    "test-agent",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	user := verifyResult.User
	if _, err := db.Exec(testdb.SQL(db, "UPDATE users SET role = 'admin' WHERE id = ?"), user.ID); err != nil {
		t.Fatal(err)
	}

	adminLogin, aerr := a.Services().Auth.AdminLogin(ctx, api.LoginInput{Email: "oscar@example.com", Password: validTestPassword()})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if !adminLogin.RequiresTwoFactor {
		t.Fatal("expected admin login to require two-factor — admins are not exempt")
	}
	if adminLogin.Session != nil {
		t.Error("gated admin login must not issue a session")
	}
	adminCode := extractCodeAfter(mailer.lastBody(), "Your code: ")
	if _, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
		ChallengeID:  adminLogin.TwoFactorChallenge,
		BindingToken: adminLogin.BindingToken(),
		Code:         adminCode,
		IP:           "127.0.0.1",
		UserAgent:    "test-agent",
	}); aerr != nil {
		t.Fatalf("admin verify should succeed: %v", aerr)
	}

	// Invite registration is gated the same way as Register.
	invite, aerr := a.Services().AdminInvite.CreateInvite(ctx, api.CreateInviteInput{Email: "pat@example.com", AdminID: user.ID})
	if aerr != nil {
		t.Fatal(aerr)
	}
	knownRaw := "test-invite-code-2fa"
	knownHash := sha256Hex(knownRaw)
	if _, err := db.Exec(testdb.SQL(db, "UPDATE invites SET code = ? WHERE id = ?"), knownHash, invite.ID); err != nil {
		t.Fatal(err)
	}

	inviteResult, aerr := a.Services().Invite.CompleteInviteRegistration(ctx, api.CompleteInviteRegistrationInput{
		Code:            knownRaw,
		Name:            "Pat",
		Password:        "Inv@lidPwd1",
		ConfirmPassword: "Inv@lidPwd1",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if !inviteResult.RequiresTwoFactor {
		t.Fatal("expected invite registration to require two-factor under RequireEmail2FA")
	}
	if inviteResult.Session != nil {
		t.Error("gated invite registration must not issue a session")
	}
	inviteCode := extractCodeAfter(mailer.lastBody(), "Your code: ")
	if _, aerr := a.Services().TwoFactor.Verify(ctx, api.VerifyTwoFactorInput{
		ChallengeID:  inviteResult.TwoFactorChallenge,
		BindingToken: inviteResult.BindingToken(),
		Code:         inviteCode,
		IP:           "127.0.0.1",
		UserAgent:    "test-agent",
	}); aerr != nil {
		t.Fatalf("invite verify should succeed: %v", aerr)
	}
}

func TestTwoFactor_Enable_RevokesOtherSessionsByDefault(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)
	ctx := context.Background()

	reg, aerr := a.Register(ctx, api.RegisterInput{Email: "quinn@example.com", Password: validTestPassword(), Name: "Quinn"})
	if aerr != nil {
		t.Fatal(aerr)
	}
	// A second session from another device.
	if _, aerr := a.Services().Auth.Login(ctx, api.LoginInput{Email: "quinn@example.com", Password: validTestPassword(), IP: "10.0.0.2", UserAgent: "second-device"}); aerr != nil {
		t.Fatal(aerr)
	}

	sessions, err := a.Trusted().Session.ListAll(ctx, reg.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions before Enable, got %d", len(sessions))
	}

	if aerr := a.Trusted().TwoFactor.Enable(ctx, api.EnableTwoFactorInput{
		UserID:            reg.User.ID,
		Password:          validTestPassword(),
		KeepOtherSessions: false,
		CallerSessionID:   reg.Session.ID,
	}); aerr != nil {
		t.Fatal(aerr)
	}

	sessions, err = a.Trusted().Session.ListAll(ctx, reg.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 {
		t.Fatalf("expected only the caller's session to survive Enable, got %d", len(sessions))
	}
	if sessions[0].ID != reg.Session.ID {
		t.Error("the surviving session should be the caller's own")
	}
}

func TestTwoFactor_Enable_KeepOtherSessionsLeavesBoth(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	mailer := &testMailer{}
	a := openAuth(t, db, mailer)
	defer closeAuth(t, a)
	ctx := context.Background()

	reg, aerr := a.Register(ctx, api.RegisterInput{Email: "ray@example.com", Password: validTestPassword(), Name: "Ray"})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if _, aerr := a.Services().Auth.Login(ctx, api.LoginInput{Email: "ray@example.com", Password: validTestPassword(), IP: "10.0.0.3", UserAgent: "second-device"}); aerr != nil {
		t.Fatal(aerr)
	}

	if aerr := a.Trusted().TwoFactor.Enable(ctx, api.EnableTwoFactorInput{
		UserID:            reg.User.ID,
		Password:          validTestPassword(),
		KeepOtherSessions: true,
		CallerSessionID:   reg.Session.ID,
	}); aerr != nil {
		t.Fatal(aerr)
	}

	sessions, err := a.Trusted().Session.ListAll(ctx, reg.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected both sessions to survive with keepOtherSessions=true, got %d", len(sessions))
	}
}

// CSRF bootstrap has one JSON contract in same-site and cross-site deployments.
func TestCSRFTopology_JSONBootstrap(t *testing.T) {
	for _, sameSite := range []http.SameSite{http.SameSiteLaxMode, http.SameSiteNoneMode} {
		t.Run(fmt.Sprint(sameSite), func(t *testing.T) {
			db, cleanup := newTestDB(t)
			defer cleanup()
			migrateDB(t, db, testdb.Driver(db))
			cfg, err := goauth.NewConfig(goauth.WithApp(goauth.AppConfig{Name: "Test", BaseURL: "https://api.example.com", Database: goauth.DatabaseConfig{DB: db, Driver: testAuthDriver(db)}}), goauth.WithSecret(goauth.Secret{Current: "0123456789abcdef0123456789abcdef"}), goauth.WithMailer(&testMailer{}), goauth.WithBrowser(goauth.BrowserConfig{AllowedOrigins: []string{"https://panel.example.com"}, Cookies: goauth.CookieConfig{SameSite: sameSite}}))
			if err != nil {
				t.Fatal(err)
			}
			a, err := goauth.New(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer closeAuth(t, a)
			h, _ := a.Handler("GET /auth/csrf-token")
			req := httptest.NewRequest("GET", "https://api.example.com/auth/csrf-token", nil)
			req.Header.Set("Origin", "https://panel.example.com")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), "token") {
				t.Fatalf("bootstrap: %d %s", w.Code, w.Body.String())
			}
			for _, cookie := range w.Result().Cookies() {
				if !cookie.HttpOnly || !cookie.Secure || cookie.Domain != "" || cookie.SameSite != sameSite {
					t.Fatalf("cookie transport: %+v", cookie)
				}
			}
		})
	}
}

func testTableQuery(db *sql.DB) string {
	switch testdb.Driver(db) {
	case "postgres":
		return "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name = ?"
	case "mysql":
		return "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?"
	default:
		return "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?"
	}
}

func testAuthDriver(db *sql.DB) goauth.Driver {
	if testdb.Driver(db) == "sqlite" {
		return goauth.DriverSQLite
	}
	return goauth.Driver(testdb.Driver(db))
}

// sessionOf and validSession adapt Auth.Authenticate's result for tests that
// only need one part of it.
func sessionOf(a goauth.Authentication, err error) (*domain.User, *domain.Session, error) {
	return a.User, a.Session, err
}

func validSession(_ goauth.Authentication, err error) bool { return err == nil }
