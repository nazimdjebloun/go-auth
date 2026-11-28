package goauth

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestNewSchemaCheckRejectsUntrackedAndDirtyBorrowedDatabase(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "auth.db")+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	cfg, err := NewConfig(minimalOpts(WithApp(AppConfig{
		Name: "schema-check", BaseURL: "http://localhost:3000", Environment: EnvironmentDev,
		Database: DatabaseConfig{DB: db, Driver: DriverSQLite},
	}), WithBrowser(BrowserConfig{}))...)
	if err != nil {
		t.Fatal(err)
	}
	if auth, err := New(t.Context(), cfg); !errors.Is(err, ErrUntrackedSchema) || auth != nil {
		if auth != nil {
			closeAuth(t, auth)
		}
		t.Fatalf("untracked startup was accepted: %v", err)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_schema WHERE name='goauth_migrations'").Scan(&count); err != nil || count != 0 {
		t.Fatal("startup created migration metadata or closed the borrowed database", err)
	}
	if _, err := Migrate(t.Context(), db, MigrationOptions{Driver: "sqlite"}); err != nil {
		t.Fatal(err)
	}
	auth, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	closeAuth(t, auth)
	if _, err := db.Exec("UPDATE goauth_migrations SET state='started', completed_at=NULL WHERE migration_id=(SELECT MAX(migration_id) FROM goauth_migrations)"); err != nil {
		t.Fatal("Auth.Close closed the borrowed database", err)
	}
	if auth, err := New(t.Context(), cfg); !errors.Is(err, ErrDirtyMigration) || auth != nil {
		if auth != nil {
			closeAuth(t, auth)
		}
		t.Fatalf("dirty startup was accepted: %v", err)
	}
	if err := db.PingContext(t.Context()); err != nil {
		t.Fatal("failed construction closed the borrowed database", err)
	}
}

func TestCompatibilityCheckDoesNotClaimStructuralVerification(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if _, err := Migrate(t.Context(), db, MigrationOptions{Driver: "sqlite"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("DROP INDEX idx_users_app_role"); err != nil {
		t.Fatal(err)
	}
	if err := CheckSchema(t.Context(), db, "sqlite"); err != nil {
		t.Fatal("compatibility metadata unexpectedly changed", err)
	}
	if err := VerifySchema(t.Context(), db, MigrationOptions{Driver: "sqlite"}); !errors.Is(err, ErrSchemaDrift) {
		t.Fatalf("live structural drift was not detected: %v", err)
	}
}

func TestStartupSchemaErrorsNameTheResolvingCommand(t *testing.T) {
	open := func(t *testing.T) (*sql.DB, *Config) {
		t.Helper()
		db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "auth.db")+"?_pragma=foreign_keys(1)")
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1)
		t.Cleanup(func() { _ = db.Close() })
		cfg, err := NewConfig(minimalOpts(WithApp(AppConfig{
			Name: "schema-guidance", BaseURL: "http://localhost:3000", Environment: EnvironmentDev,
			Database: DatabaseConfig{DB: db, Driver: DriverSQLite},
		}), WithBrowser(BrowserConfig{}))...)
		if err != nil {
			t.Fatal(err)
		}
		return db, cfg
	}
	startupError := func(t *testing.T, cfg *Config) error {
		t.Helper()
		auth, err := New(t.Context(), cfg)
		if auth != nil {
			closeAuth(t, auth)
			t.Fatal("startup accepted a database without a compatible schema")
		}
		syncErr := SyncPermissions(t.Context(), cfg)
		if syncErr == nil || syncErr.Error() != err.Error() {
			t.Fatalf("SyncPermissions guidance differs from New:\n%v\n---\n%v", syncErr, err)
		}
		return err
	}
	requireMessage := func(t *testing.T, err error, want []string, reject []string) {
		t.Helper()
		message := err.Error()
		for _, part := range want {
			if !strings.Contains(message, part) {
				t.Errorf("message lacks %q:\n%s", part, message)
			}
		}
		for _, part := range reject {
			if strings.Contains(message, part) {
				t.Errorf("message contains %q:\n%s", part, message)
			}
		}
	}

	t.Run("empty database", func(t *testing.T) {
		db, cfg := open(t)
		if err := CheckSchema(t.Context(), db, "sqlite"); !errors.Is(err, ErrSchemaNotInstalled) || !errors.Is(err, ErrUntrackedSchema) {
			t.Fatalf("CheckSchema did not classify an empty database: %v", err)
		}
		err := startupError(t, cfg)
		var failure *MigrationError
		if !errors.Is(err, ErrSchemaNotInstalled) || !errors.Is(err, ErrUntrackedSchema) || !errors.As(err, &failure) {
			t.Fatalf("startup error lost its identities: %v", err)
		}
		requireMessage(t, err,
			[]string{"no go-auth schema yet", `go tool goauth migrate --driver sqlite --dsn "$DATABASE_URL"`, "goauth.Migrate"},
			[]string{"adopt", "dirty=", "phase"})
	})

	t.Run("untracked existing objects", func(t *testing.T) {
		db, cfg := open(t)
		if _, err := db.Exec("CREATE TABLE users (id TEXT PRIMARY KEY)"); err != nil {
			t.Fatal(err)
		}
		err := startupError(t, cfg)
		if errors.Is(err, ErrSchemaNotInstalled) || !errors.Is(err, ErrUntrackedSchema) {
			t.Fatalf("existing objects were not reported as untracked: %v", err)
		}
		requireMessage(t, err,
			[]string{`already contains "users"`, `go tool goauth migrate adopt --baseline 1 --driver sqlite --dsn "$DATABASE_URL"`},
			[]string{"dirty=", "phase"})
	})

	t.Run("incomplete migration", func(t *testing.T) {
		db, cfg := open(t)
		if _, err := Migrate(t.Context(), db, MigrationOptions{Driver: "sqlite"}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("UPDATE goauth_migrations SET state='started', completed_at=NULL WHERE migration_id=(SELECT MAX(migration_id) FROM goauth_migrations)"); err != nil {
			t.Fatal(err)
		}
		err := startupError(t, cfg)
		if !errors.Is(err, ErrDirtyMigration) {
			t.Fatalf("dirty startup lost its identity: %v", err)
		}
		requireMessage(t, err,
			[]string{"did not complete", `go tool goauth migrate status --driver sqlite --dsn "$DATABASE_URL"`, "repair or retry"},
			[]string{"adopt"})
	})

	t.Run("older revision", func(t *testing.T) {
		db, cfg := open(t)
		if _, err := Migrate(t.Context(), db, MigrationOptions{Driver: "sqlite"}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("DELETE FROM goauth_migrations WHERE migration_id=(SELECT MAX(migration_id) FROM goauth_migrations)"); err != nil {
			t.Fatal(err)
		}
		err := startupError(t, cfg)
		if !errors.Is(err, ErrIncompatibleSchema) {
			t.Fatalf("revision mismatch lost its identity: %v", err)
		}
		requireMessage(t, err,
			[]string{"does not match this go-auth release", "apply the pending migrations", `go tool goauth migrate --driver sqlite`},
			[]string{"adopt"})
	})
}
