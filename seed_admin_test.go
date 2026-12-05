package goauth_test

import (
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	_ "github.com/go-sql-driver/mysql"
	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/goauthtest"
	"github.com/nazimdjebloun/go-auth/provider/google"
	_ "modernc.org/sqlite"
)

const seedPassword = "seed-admin-password-1"

// seedBackends runs fn on SQLite, and on Postgres and MySQL when their test
// servers are configured. An unconfigured server gets no subtest rather than a
// skipped one: the backend runner fails on any skip, and each of its jobs
// configures only its own server.
func seedBackends(t *testing.T, fn func(t *testing.T, db goauthtest.Database)) {
	t.Run("sqlite", func(t *testing.T) { fn(t, goauthtest.SQLite(t)) })
	for _, b := range []struct{ name, env string }{{"postgres", "GOAUTH_POSTGRES_DSN"}, {"mysql", "GOAUTH_MYSQL_TEST_DSN"}} {
		url := os.Getenv(b.env)
		if url == "" {
			continue
		}
		t.Run(b.name, func(t *testing.T) {
			if b.name == "postgres" {
				fn(t, goauthtest.Postgres(t, url))
			} else {
				fn(t, goauthtest.MySQL(t, url))
			}
		})
	}
}

func seedOptions(extra ...goauth.Option) []goauth.Option {
	return append([]goauth.Option{goauth.WithAudit(goauth.AuditConfig{Enabled: true})}, extra...)
}

func TestSeedAdminCreatesOneAdministrator(t *testing.T) {
	seedBackends(t, func(t *testing.T, db goauthtest.Database) {
		app := goauthtest.New(t, db, seedOptions()...)
		auth := app.Auth.Trusted().Auth

		admin, err := auth.SeedAdmin(t.Context(), api.SeedAdminInput{Email: " Ana@Example.com ", Password: seedPassword})
		if err != nil {
			t.Fatal(err)
		}
		if admin.Email != "ana@example.com" || admin.Name != "ana" || admin.Role != domain.RoleAdmin || !admin.IsVerified {
			t.Fatalf("seeded admin = %+v", admin)
		}

		// The password was hashed with this instance's hasher: admin sign-in
		// accepts it and sends the second factor through the app's mailer.
		login, err := auth.AdminLogin(t.Context(), api.LoginInput{Email: "ana@example.com", Password: seedPassword})
		if err != nil || !login.RequiresTwoFactor {
			t.Fatalf("admin login: %+v, %v", login, err)
		}
		app.Mail.Last(t, "ana@example.com")

		if _, err := auth.SeedAdmin(t.Context(), api.SeedAdminInput{Email: "bo@example.com", Password: seedPassword}); !errors.Is(err, domain.ErrAdminExists) {
			t.Fatalf("second admin without Force: %v, want ErrAdminExists", err)
		}
		if _, err := auth.SeedAdmin(t.Context(), api.SeedAdminInput{Email: "ana@example.com", Password: seedPassword, Force: true}); !errors.Is(err, domain.ErrEmailExists) {
			t.Fatalf("existing email: %v, want ErrEmailExists", err)
		}
		bo, err := auth.SeedAdmin(t.Context(), api.SeedAdminInput{Email: "bo@example.com", Name: "Bo", Password: seedPassword, Force: true})
		if err != nil || bo.Name != "Bo" || bo.Role != domain.RoleAdmin {
			t.Fatalf("second admin with Force: %+v, %v", bo, err)
		}

		entries, err := app.Auth.Trusted().AuditLog.List(t.Context(), api.ListAuditLogsInput{EventTypes: []string{string(audit.EventAdminUserCreated)}})
		if err != nil || len(entries) != 2 {
			t.Fatalf("admin.user.created entries = %d, %v; want 2", len(entries), err)
		}
	})
}

func TestSeedAdminUsesTheConfiguredPasswordPolicy(t *testing.T) {
	app := goauthtest.New(t, goauthtest.SQLite(t), seedOptions(
		goauth.WithSecurity(goauth.SecurityConfig{PasswordPolicy: domain.PasswordPolicy{MinLength: 30}}),
	)...)
	// seedPassword passes the default policy, not this one.
	_, err := app.Auth.Trusted().Auth.SeedAdmin(t.Context(), api.SeedAdminInput{Email: "ana@example.com", Password: seedPassword})
	if !errors.Is(err, domain.ErrPasswordWeak) {
		t.Fatalf("short password: %v, want ErrPasswordWeak", err)
	}
}

func TestSeedAdminPeppersThePassword(t *testing.T) {
	app := goauthtest.New(t, goauthtest.SQLite(t), seedOptions(
		goauth.WithPasswordHashing(goauth.PasswordHashingConfig{BcryptCost: 4, Pepper: goauth.PasswordPepperConfig{
			CurrentVersion: 3, Keys: map[uint32]string{3: "seed-admin-pepper-0123456789abcdef"},
		}}),
	)...)
	admin, err := app.Auth.Trusted().Auth.SeedAdmin(t.Context(), api.SeedAdminInput{Email: "ana@example.com", Password: seedPassword})
	if err != nil {
		t.Fatal(err)
	}
	if admin.PasswordPepperVersion == nil || *admin.PasswordPepperVersion != 3 {
		t.Fatalf("pepper version = %v, want 3", admin.PasswordPepperVersion)
	}
}

func TestSeedAdminRefusesWithoutPasswordSignIn(t *testing.T) {
	app := goauthtest.New(t, goauthtest.SQLite(t),
		goauth.WithAuthentication(goauth.AuthenticationConfig{OAuth: true}),
		goauth.WithProvider(google.New(google.Config{ClientID: "id", ClientSecret: "secret", RedirectURL: goauthtest.BaseURL + "/callback"})),
	)
	_, err := app.Auth.Trusted().Auth.SeedAdmin(t.Context(), api.SeedAdminInput{Email: "ana@example.com", Password: seedPassword})
	if !errors.Is(err, domain.ErrSignInMethodDisabled) {
		t.Fatalf("password sign-in off: %v, want ErrSignInMethodDisabled", err)
	}
}

func TestSeedAdminWithAppPermissions(t *testing.T) {
	seedBackends(t, func(t *testing.T, db goauthtest.Database) {
		app := goauthtest.New(t, db, seedOptions(
			goauth.WithAppPermissions(goauth.AppPermissionsConfig{Enabled: true}),
		)...)
		auth := app.Auth.Trusted().Auth

		first, err := auth.SeedAdmin(t.Context(), api.SeedAdminInput{Email: "ana@example.com", Password: seedPassword})
		if err != nil || first.AppRoleID == nil {
			t.Fatalf("first admin: %+v, %v", first, err)
		}
		if _, err := auth.SeedAdmin(t.Context(), api.SeedAdminInput{Email: "bo@example.com", Password: seedPassword}); !errors.Is(err, domain.ErrAdminExists) {
			t.Fatalf("second admin without Force: %v, want ErrAdminExists", err)
		}
		second, err := auth.SeedAdmin(t.Context(), api.SeedAdminInput{Email: "bo@example.com", Password: seedPassword, Force: true})
		if err != nil || second.AppRoleID == nil || *second.AppRoleID != *first.AppRoleID {
			t.Fatalf("second admin with Force: %+v, %v; want role %s", second, err, *first.AppRoleID)
		}
	})
}

// Concurrent runs create one administrator. The others get ErrEmailExists or
// ErrAdminExists, or on MySQL may fail with a deadlock that wrote nothing.
func TestSeedAdminConcurrentRunsCreateOne(t *testing.T) {
	seedBackends(t, func(t *testing.T, db goauthtest.Database) {
		for _, appPermissions := range []bool{false, true} {
			name := "role"
			if appPermissions {
				name = "app permissions"
			}
			t.Run(name, func(t *testing.T) {
				// Each mode needs its own empty database.
				db := db
				if appPermissions {
					db = sameServer(t, db)
				}
				options := seedOptions()
				if appPermissions {
					options = append(options, goauth.WithAppPermissions(goauth.AppPermissionsConfig{Enabled: true}))
				}
				auth := goauthtest.New(t, db, options...).Auth.Trusted().Auth
				const replicas = 4
				errs := make([]error, replicas)
				var wg sync.WaitGroup
				for i := range replicas {
					wg.Go(func() {
						_, errs[i] = auth.SeedAdmin(t.Context(), api.SeedAdminInput{Email: "ana@example.com", Password: seedPassword})
					})
				}
				wg.Wait()
				created := 0
				for _, err := range errs {
					switch {
					case err == nil:
						created++
					case errors.Is(err, domain.ErrEmailExists), errors.Is(err, domain.ErrAdminExists):
					case db.Driver == goauth.DriverMySQL && strings.Contains(err.Error(), "Deadlock"):
					default:
						t.Errorf("replica: %v", err)
					}
				}
				var users int
				if err := db.DB.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM users").Scan(&users); err != nil {
					t.Fatal(err)
				}
				if created != 1 || users != 1 {
					t.Fatalf("%d runs succeeded and %d users exist, want 1 and 1 (%v)", created, users, errs)
				}
			})
		}
	})
}

// sameServer returns a new empty database of the same kind as db.
func sameServer(t *testing.T, db goauthtest.Database) goauthtest.Database {
	t.Helper()
	switch db.Driver {
	case goauth.DriverPostgres:
		return goauthtest.Postgres(t, os.Getenv("GOAUTH_POSTGRES_DSN"))
	case goauth.DriverMySQL:
		return goauthtest.MySQL(t, os.Getenv("GOAUTH_MYSQL_TEST_DSN"))
	default:
		return goauthtest.SQLite(t)
	}
}
