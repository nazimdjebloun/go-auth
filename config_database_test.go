package goauth

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestNewConfigDatabaseValidation(t *testing.T) {
	// These handles cannot connect. Configuration validation must inspect only
	// their presence, leaving connectivity and ownership to New.
	db := &sql.DB{}
	pool := &pgxpool.Pool{}
	// A randomized credential proves the redaction assertion below against a
	// value that exists only in this run.
	password := "dummy-" + uuid.NewString()
	dsn := "postgres://fixture:" + password + "@localhost/app"
	const sourceConflict = "App.Database: must set exactly one of URL, DB or Pool"
	const poolDriver = "App.Database.Pool: requires Driver: DriverPostgres"
	for _, tc := range []struct {
		name     string
		database DatabaseConfig
		want     string
	}{
		{name: "postgres URL", database: DatabaseConfig{Driver: DriverPostgres, URL: dsn}},
		{name: "mysql URL", database: DatabaseConfig{Driver: DriverMySQL, URL: "fixture"}},
		{name: "sqlite URL", database: DatabaseConfig{Driver: DriverSQLite, URL: ":memory:"}},
		{name: "postgres DB", database: DatabaseConfig{Driver: DriverPostgres, DB: db}},
		{name: "mysql DB", database: DatabaseConfig{Driver: DriverMySQL, DB: db}},
		{name: "sqlite DB", database: DatabaseConfig{Driver: DriverSQLite, DB: db}},
		{name: "postgres Pool", database: DatabaseConfig{Driver: DriverPostgres, Pool: pool}},
		{name: "Pool without Driver", database: DatabaseConfig{Pool: pool}},
		{name: "URL with limits", database: DatabaseConfig{Driver: DriverPostgres, URL: dsn, MaxOpenConns: 50, MaxIdleConns: NoIdleConns, ConnMaxLifetime: time.Hour, ConnMaxIdleTime: time.Minute}},
		{
			name:     "DB with MaxOpenConns",
			database: DatabaseConfig{Driver: DriverPostgres, DB: db, MaxOpenConns: 50},
			want:     "App.Database.MaxOpenConns: applies only to URL and would be ignored with a borrowed DB; set it on the *sql.DB before passing it",
		},
		{
			name:     "DB with NoIdleConns",
			database: DatabaseConfig{Driver: DriverPostgres, DB: db, MaxIdleConns: NoIdleConns},
			want:     "App.Database.MaxIdleConns: applies only to URL",
		},
		{
			name:     "DB with ConnMaxIdleTime",
			database: DatabaseConfig{Driver: DriverMySQL, DB: db, ConnMaxIdleTime: time.Minute},
			want:     "App.Database.ConnMaxIdleTime: applies only to URL",
		},
		{
			name:     "Pool with ConnMaxLifetime",
			database: DatabaseConfig{Pool: pool, ConnMaxLifetime: time.Hour},
			want:     "App.Database.ConnMaxLifetime: applies only to URL and would be ignored with a borrowed Pool; set it on the pgxpool.Config before opening the pool",
		},
		{
			name:     "no source",
			database: DatabaseConfig{Driver: DriverPostgres},
			want:     "App.Database: requires one of URL, DB or Pool",
		},
		{
			name:     "URL and DB",
			database: DatabaseConfig{Driver: DriverPostgres, URL: dsn, DB: db},
			want:     sourceConflict,
		},
		{
			name:     "URL and Pool",
			database: DatabaseConfig{Driver: DriverPostgres, URL: dsn, Pool: pool},
			want:     sourceConflict,
		},
		{
			name:     "DB and Pool",
			database: DatabaseConfig{Driver: DriverPostgres, DB: db, Pool: pool},
			want:     sourceConflict,
		},
		{
			name:     "all sources",
			database: DatabaseConfig{Driver: DriverPostgres, URL: dsn, DB: db, Pool: pool},
			want:     sourceConflict,
		},
		{
			name:     "empty driver",
			database: DatabaseConfig{DB: db},
			want:     "App.Database.Driver: required",
		},
		{
			name:     "unsupported driver",
			database: DatabaseConfig{Driver: "mongo", DB: db},
			want:     `App.Database.Driver: is not supported`,
		},
		{
			name:     "sqlite CLI alias",
			database: DatabaseConfig{Driver: "sqlite", DB: db},
			want:     `App.Database.Driver: is not supported`,
		},
		{
			name:     "sqlite Pool",
			database: DatabaseConfig{Driver: DriverSQLite, Pool: pool},
			want:     poolDriver,
		},
		{
			name:     "mysql Pool",
			database: DatabaseConfig{Driver: DriverMySQL, Pool: pool},
			want:     poolDriver,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := NewConfig(minimalOpts(WithApp(AppConfig{
				Name: "app", BaseURL: "https://example.com", Database: tc.database,
			}))...)
			if tc.want == "" {
				if err != nil || cfg == nil {
					t.Fatalf("valid database rejected: config present=%v, err=%v", cfg != nil, err)
				}
				return
			}
			if cfg != nil || err == nil {
				t.Fatalf("invalid database: config present=%v, err=%v", cfg != nil, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), dsn) || strings.Contains(err.Error(), password) {
				t.Fatal("database configuration error exposed connection credentials")
			}
		})
	}
}

// A pgx pool can only be PostgreSQL, so Driver may be left out with it.
func TestPoolDefaultsToPostgres(t *testing.T) {
	cfg, err := NewConfig(minimalOpts(WithApp(AppConfig{
		Name: "app", BaseURL: "https://example.com", Database: DatabaseConfig{Pool: &pgxpool.Pool{}},
	}))...)
	if err != nil {
		t.Fatal(err)
	}
	d, err := cfg.Describe()
	if err != nil {
		t.Fatal(err)
	}
	if d.Database.Driver != DriverPostgres || d.Database.Source != "pool" {
		t.Fatalf("database = %+v, want a postgres pool", d.Database)
	}
}

func TestNewRevalidatesDatabaseOptions(t *testing.T) {
	for _, tc := range []struct {
		name     string
		database DatabaseConfig
		want     string
		field    string
		code     ConfigIssueCode
	}{
		{
			name:     "multiple sources",
			database: DatabaseConfig{Driver: DriverPostgres, URL: "fixture", DB: &sql.DB{}},
			want:     "App.Database: must set exactly one of URL, DB or Pool",
			field:    "App.Database", code: ConfigConflict,
		},
		{
			name:     "unsupported driver",
			database: DatabaseConfig{Driver: "mongo", DB: &sql.DB{}},
			want:     `App.Database.Driver: is not supported`,
			field:    "App.Database.Driver", code: ConfigUnsupported,
		},
		{
			name:     "incompatible Pool",
			database: DatabaseConfig{Driver: DriverSQLite, Pool: &pgxpool.Pool{}},
			want:     "App.Database.Pool: requires Driver: DriverPostgres",
			field:    "App.Database.Pool", code: ConfigConflict,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := NewConfig(minimalOpts()...)
			if err != nil {
				t.Fatal(err)
			}
			changeAfterValidation(cfg, WithApp(AppConfig{
				Name: "app", BaseURL: "https://example.com", Database: tc.database,
			}))
			auth, err := New(t.Context(), cfg)
			if auth != nil {
				closeAuth(t, auth)
				t.Fatal("New accepted invalid database options in a config changed after validation")
			}
			var issue *ConfigIssue
			if !errors.As(err, &issue) || issue.Field != tc.field || issue.Code != tc.code ||
				!strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want configuration rejection containing %q", err, tc.want)
			}
		})
	}
}
