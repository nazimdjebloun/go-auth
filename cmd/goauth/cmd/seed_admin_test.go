package cmd

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/goauthtest"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/nazimdjebloun/go-auth/internal/storage"
	"github.com/nazimdjebloun/go-auth/mailer"
	"github.com/nazimdjebloun/go-auth/port"
	"github.com/spf13/cobra"
)

// ─── fakes ──────────────────────────────────────────────────

type fakeUserRepo struct {
	byEmail map[string]*domain.User
	created []*domain.User
	admins  int

	listErr   error
	createErr error
}

func newFakeUserRepo() *fakeUserRepo {
	return &fakeUserRepo{byEmail: map[string]*domain.User{}}
}

func (f *fakeUserRepo) Create(_ context.Context, user *domain.User) error {
	if f.createErr != nil {
		return f.createErr
	}
	f.byEmail[user.Email] = user
	f.created = append(f.created, user)
	if user.Role == domain.RoleAdmin {
		f.admins++
	}
	return nil
}

func (f *fakeUserRepo) GetByID(_ context.Context, _ string) (*domain.User, error) {
	return nil, nil
}

func (f *fakeUserRepo) GetByIDForUpdate(ctx context.Context, id string) (*domain.User, error) {
	return f.GetByID(ctx, id)
}

func (f *fakeUserRepo) GetByEmail(_ context.Context, email string) (*domain.User, error) {
	return f.byEmail[email], nil
}

func (f *fakeUserRepo) Update(_ context.Context, _ *domain.User) error { return nil }
func (f *fakeUserRepo) Delete(_ context.Context, _ string) error       { return nil }

func (f *fakeUserRepo) List(_ context.Context, _ storage.UserFilter) ([]domain.User, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return nil, nil
}

func (f *fakeUserRepo) Count(_ context.Context, filter storage.UserFilter) (int, error) {
	if f.listErr != nil {
		return 0, f.listErr
	}
	if filter.Role != nil && *filter.Role == domain.RoleAdmin {
		return f.admins, nil
	}
	return len(f.byEmail), nil
}

func (f *fakeUserRepo) CountByDay(_ context.Context, _ storage.UserFilter) ([]api.DailyCount, error) {
	return nil, nil
}
func (f *fakeUserRepo) SetPasswordAndVerify(_ context.Context, _ storage.SetPasswordAndVerifyInput) (bool, error) {
	return true, nil
}
func (f *fakeUserRepo) SetBanStatus(_ context.Context, _ string, _ bool, _ *time.Time, _ time.Time) error {
	return nil
}
func (f *fakeUserRepo) UpdateLastLoginAt(_ context.Context, _ string, _ time.Time) error {
	return nil
}
func (f *fakeUserRepo) UpdatePasswordHash(_ context.Context, _, _ string, _ *uint32, _ string, _ *uint32, _ time.Time) (bool, error) {
	return false, nil
}
func (f *fakeUserRepo) SetTwoFactorEnabled(_ context.Context, _ string, _ bool, _ time.Time) error {
	return nil
}
func (f *fakeUserRepo) UpdateName(_ context.Context, _, _ string, _ time.Time) (bool, error) {
	return true, nil
}
func (f *fakeUserRepo) VerifyEmailIfMatches(_ context.Context, _, _ string, _ time.Time) (bool, error) {
	return true, nil
}
func (f *fakeUserRepo) WithAdminGuard(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}
func (f *fakeUserRepo) DeleteWithAdminGuard(_ context.Context, _ string) (bool, error) {
	return true, nil
}
func (f *fakeUserRepo) BanWithAdminGuard(_ context.Context, _ string, _ bool, _ *time.Time, _ time.Time) (bool, error) {
	return true, nil
}
func (f *fakeUserRepo) DemoteWithAdminGuard(_ context.Context, _ string, _ domain.Role, _ time.Time) (bool, error) {
	return true, nil
}

type fakeMailer struct {
	sendErr     error
	sent        []string
	lastSubject string
	lastHTML    string
	lastBody    string
}

func (f *fakeMailer) Send(_ context.Context, msg port.Message) error {
	to, subject, html, text := msg.To, msg.Subject, msg.HTML, msg.Text
	if f.sendErr != nil {
		return f.sendErr
	}
	f.sent = append(f.sent, to)
	f.lastSubject = subject
	f.lastHTML = html
	f.lastBody = text
	return nil
}

func testDeps(repo *fakeUserRepo, mailer port.Mailer) seedAdminDeps {
	return seedAdminDeps{
		repo:   repo,
		mailer: mailer,
		hash:   func(s string) (string, error) { return "hashed:" + s, nil },
		now:    func() time.Time { return time.Unix(0, 0).UTC() },
		genID:  func() string { return "fixed-id" },
	}
}

// ─── mode detection: email ──────────────────────────────────

func TestResolveAdminEmail_EnvVarWins(t *testing.T) {
	email, err := resolveAdminEmail("env@example.com", false, true, func(string) (string, error) {
		t.Fatal("should not prompt when env var is set")
		return "", nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if email != "env@example.com" {
		t.Fatalf("expected env@example.com, got %s", email)
	}
}

func TestResolveAdminEmail_NonInteractiveNoEnv_Errors(t *testing.T) {
	_, err := resolveAdminEmail("", true, true, func(string) (string, error) {
		t.Fatal("should not prompt in non-interactive mode")
		return "", nil
	})
	if err == nil {
		t.Fatal("expected error when ADMIN_EMAIL unset and --non-interactive passed")
	}
}

func TestResolveAdminEmail_NoTTYNoEnv_Errors(t *testing.T) {
	_, err := resolveAdminEmail("", false, false, func(string) (string, error) {
		t.Fatal("should not prompt when stdin is not a TTY")
		return "", nil
	})
	if err == nil {
		t.Fatal("expected error when ADMIN_EMAIL unset and stdin is not a TTY")
	}
}

func TestResolveAdminEmail_TTYPrompts(t *testing.T) {
	email, err := resolveAdminEmail("", false, true, func(_ string) (string, error) {
		return "typed@example.com", nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if email != "typed@example.com" {
		t.Fatalf("expected typed@example.com, got %s", email)
	}
}

// ─── mode detection + validation: password ──────────────────

var defaultPolicy = (domain.PasswordPolicy{}).WithDefaults()

func TestResolveAdminPasswordPreservesWhitespace(t *testing.T) {
	want := " Abcdef1! "
	got, generated, err := resolveAdminPassword("", false, true, defaultPolicy, func(string) (string, error) { return want, nil })
	if err != nil || generated || got != want {
		t.Fatalf("typed password was changed: generated=%t err=%v", generated, err)
	}
}

func TestResolveAdminPasswordChecksHasherAndGeneratedBounds(t *testing.T) {
	if _, _, err := resolveAdminPassword(strings.Repeat("a", 72)+"1", true, false, defaultPolicy, nil); err == nil {
		t.Fatal("bcrypt-overflow admin password accepted")
	}
	if _, _, err := resolveAdminPassword("", true, false, domain.PasswordPolicy{MinLength: 8, MaxLength: 16}, nil); err == nil {
		t.Fatal("generated password violated configured maximum")
	}
}

func TestResolveAdminPassword_EnvVarValid(t *testing.T) {
	pw, generated, err := resolveAdminPassword("Sup3rSecret", false, true, defaultPolicy, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if generated {
		t.Fatal("expected generated=false for env-supplied password")
	}
	if pw != "Sup3rSecret" {
		t.Fatalf("expected password to be passed through, got %s", pw)
	}
}

func TestResolveAdminPassword_EnvVarWeak_Rejected(t *testing.T) {
	_, _, err := resolveAdminPassword("short", false, true, defaultPolicy, nil)
	if err == nil {
		t.Fatal("expected error for weak ADMIN_PASSWORD")
	}
}

func TestResolveAdminPassword_NonInteractive_AutoGenerates(t *testing.T) {
	pw, generated, err := resolveAdminPassword("", true, true, defaultPolicy, func(string) (string, error) {
		t.Fatal("should not prompt in non-interactive mode")
		return "", nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !generated {
		t.Fatal("expected generated=true")
	}
	if authErr := defaultPolicy.Validate(pw); authErr != nil {
		t.Fatalf("generated password fails policy: %v", authErr)
	}
}

func TestResolveAdminPassword_TTYEmptyInput_AutoGenerates(t *testing.T) {
	pw, generated, err := resolveAdminPassword("", false, true, defaultPolicy, func(string) (string, error) {
		return "", nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !generated {
		t.Fatal("expected generated=true when prompt returns empty input")
	}
	if pw == "" {
		t.Fatal("expected a non-empty generated password")
	}
}

func TestResolveAdminPassword_TTYTypedWeak_Rejected(t *testing.T) {
	_, _, err := resolveAdminPassword("", false, true, defaultPolicy, func(string) (string, error) {
		return "weak", nil
	})
	if err == nil {
		t.Fatal("expected error for weak typed password")
	}
}

func TestGeneratePassword_SatisfiesStrictPolicy(t *testing.T) {
	strict := domain.PasswordPolicy{MinLength: 12, RequireUppercase: true, RequireDigit: true, RequireSpecial: true}
	for i := 0; i < 50; i++ {
		pw, err := generatePassword()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if authErr := strict.Validate(pw); authErr != nil {
			t.Fatalf("generated password %q fails strict policy: %v", pw, authErr)
		}
	}
}

// ─── mailer resolution ───────────────────────────────────────

func TestResolveSMTPConfig_PortPrecedenceAndValidation(t *testing.T) {
	tests := []struct {
		name    string
		envPort string
		flag    string
		want    int
		wantErr string
	}{
		{name: "default", want: 587},
		{name: "environment", envPort: "2525", want: 2525},
		{name: "explicit flag", flag: "465", want: 465},
		{name: "flag overrides environment", envPort: "invalid", flag: "465", want: 465},
		{name: "invalid environment", envPort: "invalid", wantErr: "invalid SMTP_PORT"},
		{name: "zero environment", envPort: "0", wantErr: "between 1 and 65535"},
		{name: "out of range flag", flag: "65536", wantErr: "between 1 and 65535"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SMTP_PORT", tc.envPort)
			cmd := &cobra.Command{}
			cmd.Flags().Int("smtp-port", 587, "")
			for _, name := range []string{"smtp-host", "smtp-from", "smtp-user", "smtp-pass", "smtp-tls"} {
				cmd.Flags().String(name, "", "")
			}
			if tc.flag != "" {
				if err := cmd.Flags().Set("smtp-port", tc.flag); err != nil {
					t.Fatal(err)
				}
			}
			config, err := resolveSMTPConfig(cmd)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("resolveSMTPConfig error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveSMTPConfig: %v", err)
			}
			if config.Port != tc.want {
				t.Fatalf("SMTP port = %d, want %d", config.Port, tc.want)
			}
		})
	}
}

func TestResolveMailer_DevNoSMTP_UsesLogMailer(t *testing.T) {
	m, err := resolveMailer(goauth.EnvironmentDev, smtpConfig{}, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := m.(*mailer.Log); !ok {
		t.Fatalf("expected *mailer.Log, got %T", m)
	}
}

func TestResolveMailer_StagingNoSMTPNoSkip_Errors(t *testing.T) {
	_, err := resolveMailer(goauth.EnvironmentStaging, smtpConfig{}, false)
	if err == nil {
		t.Fatal("expected error when staging has no SMTP config and check isn't skipped")
	}
}

func TestResolveMailer_StagingNoSMTPWithSkip_ReturnsNilMailer(t *testing.T) {
	m, err := resolveMailer(goauth.EnvironmentStaging, smtpConfig{}, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if m != nil {
		t.Fatalf("expected nil mailer when skip-mailer-check has no SMTP config, got %T", m)
	}
}

func TestResolveMailer_WithSMTPFields_BuildsSMTP(t *testing.T) {
	m, err := resolveMailer(goauth.EnvironmentProd, smtpConfig{Host: "smtp.example.com", From: "auth@example.com", Port: 587}, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := m.(*mailer.SMTP); !ok {
		t.Fatalf("expected *mailer.SMTP, got %T", m)
	}
}

// ─── account-created email delivery ─────────────────────────

// The HTML and text bodies used to be the same plain string passed twice, so
// every client rendered the text version. Pin that they arrive distinct.
func TestSeedAdmin_SendsDistinctHTMLAndTextBodies(t *testing.T) {
	repo := newFakeUserRepo()
	mailer := &fakeMailer{}
	_, err := seedAdmin(context.Background(), seedAdminParams{email: "admin@example.com", password: "Sup3rSecret"}, testDeps(repo, mailer))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mailer.lastSubject != adminAccountCreatedSubject {
		t.Fatalf("expected subject %q, got %q", adminAccountCreatedSubject, mailer.lastSubject)
	}
	if mailer.lastHTML == mailer.lastBody {
		t.Fatal("expected distinct HTML and text bodies, got the same string for both")
	}
	if !strings.Contains(mailer.lastHTML, "<html") {
		t.Fatalf("expected the HTML argument to carry markup, got %q", mailer.lastHTML)
	}
	if strings.Contains(mailer.lastBody, "<") {
		t.Fatalf("expected the text argument to carry no markup, got %q", mailer.lastBody)
	}
}

// ─── core seeding logic: duplicate guards + mailer-abort-before-write ─────

func TestSeedAdmin_HappyPath(t *testing.T) {
	repo := newFakeUserRepo()
	mailer := &fakeMailer{}
	user, err := seedAdmin(context.Background(), seedAdminParams{email: "admin@example.com", password: "Sup3rSecret"}, testDeps(repo, mailer))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if user.Role != domain.RoleAdmin {
		t.Fatalf("expected admin role, got %s", user.Role)
	}
	if !user.IsVerified {
		t.Fatal("expected seeded admin to be marked verified")
	}
	if len(mailer.sent) != 1 || mailer.sent[0] != "admin@example.com" {
		t.Fatalf("expected verification email sent to admin@example.com, got %v", mailer.sent)
	}
	if len(repo.created) != 1 {
		t.Fatalf("expected exactly one user created, got %d", len(repo.created))
	}
}

func TestSeedAdmin_DuplicateEmail_Rejected(t *testing.T) {
	repo := newFakeUserRepo()
	repo.byEmail["admin@example.com"] = &domain.User{Email: "admin@example.com"}
	mailer := &fakeMailer{}

	_, err := seedAdmin(context.Background(), seedAdminParams{email: "admin@example.com", password: "Sup3rSecret"}, testDeps(repo, mailer))
	if err == nil {
		t.Fatal("expected error for duplicate email")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected 'already exists' error, got: %v", err)
	}
	if len(repo.created) != 0 {
		t.Fatal("expected nothing written to the database")
	}
	if len(mailer.sent) != 0 {
		t.Fatal("expected no mailer send when email already exists")
	}
}

func TestSeedAdmin_DuplicateAdmin_RejectedWithoutForce(t *testing.T) {
	repo := newFakeUserRepo()
	repo.admins = 1
	mailer := &fakeMailer{}

	_, err := seedAdmin(context.Background(), seedAdminParams{email: "second@example.com", password: "Sup3rSecret"}, testDeps(repo, mailer))
	if err == nil {
		t.Fatal("expected error when an admin already exists and --force is not passed")
	}
	if !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected error to mention --force, got: %v", err)
	}
	if len(repo.created) != 0 {
		t.Fatal("expected nothing written to the database")
	}
}

func TestSeedAdmin_DuplicateAdmin_AllowedWithForce(t *testing.T) {
	repo := newFakeUserRepo()
	repo.admins = 1
	mailer := &fakeMailer{}

	_, err := seedAdmin(context.Background(), seedAdminParams{email: "second@example.com", password: "Sup3rSecret", force: true}, testDeps(repo, mailer))
	if err != nil {
		t.Fatalf("unexpected error with --force: %v", err)
	}
	if len(repo.created) != 1 {
		t.Fatal("expected the second admin to be created")
	}
}

func TestSeedAdmin_MailerFailure_AbortsBeforeDBWrite(t *testing.T) {
	repo := newFakeUserRepo()
	mailer := &fakeMailer{sendErr: errors.New("smtp: connection refused")}

	_, err := seedAdmin(context.Background(), seedAdminParams{email: "admin@example.com", password: "Sup3rSecret"}, testDeps(repo, mailer))
	if err == nil {
		t.Fatal("expected error when mailer send fails")
	}
	if len(repo.created) != 0 {
		t.Fatal("expected nothing written to the database after a failed mailer send")
	}
	if got, err := repo.GetByEmail(context.Background(), "admin@example.com"); err != nil || got != nil {
		t.Fatalf("expected GetByEmail to still return nothing, got user=%v err=%v", got, err)
	}
}

func TestSeedAdmin_SkipMailerCheck_SkipsSendAndStillCreates(t *testing.T) {
	repo := newFakeUserRepo()

	_, err := seedAdmin(context.Background(), seedAdminParams{email: "admin@example.com", password: "Sup3rSecret", skipMailerCheck: true}, testDeps(repo, nil))
	if err != nil {
		t.Fatalf("unexpected error with skipMailerCheck and nil mailer: %v", err)
	}
	if len(repo.created) != 1 {
		t.Fatal("expected the admin to be created even with no mailer, since the check was skipped")
	}
}

// With --app-permissions the command shares SeedAdmin's service code: the
// first administrator initializes app permissions, and a later one needs
// --force and gets the same protected role.
func TestSeedAdmin_AppPermissions(t *testing.T) {
	db := goauthtest.SQLite(t)
	db.DB.SetMaxOpenConns(1)
	store := sqlstore.NewDB(db.DB, "sqlite")
	deps := seedAdminDeps{
		appDB:  store,
		repo:   sqlstore.NewUserRepository(store),
		mailer: &fakeMailer{},
		hash:   func(s string) (string, error) { return "hashed:" + s, nil },
		now:    func() time.Time { return time.Now().UTC() },
		genID:  uuid.NewString,
	}
	first, err := seedAdmin(t.Context(), seedAdminParams{email: "first@example.com", password: "Sup3rSecret"}, deps)
	if err != nil || first.AppRoleID == nil {
		t.Fatalf("first admin: %+v, %v", first, err)
	}
	if _, err := seedAdmin(t.Context(), seedAdminParams{email: "second@example.com", password: "Sup3rSecret"}, deps); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("second admin without --force: %v", err)
	}
	second, err := seedAdmin(t.Context(), seedAdminParams{email: "second@example.com", password: "Sup3rSecret", force: true}, deps)
	if err != nil || second.AppRoleID == nil || *second.AppRoleID != *first.AppRoleID {
		t.Fatalf("second admin with --force: %+v, %v", second, err)
	}
}
