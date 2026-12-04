package goauthtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/internal/sqldriver"
)

// Database is a fresh database for one test with the go-auth schema already
// applied. Your own tables go in the same database: open DB, or connect to
// URL, and create them before you build the app under test.
type Database struct {
	DB     *sql.DB
	Driver goauth.Driver
	// URL connects to this test's database, for code that opens its own
	// connection. For Postgres it names the database created for the test.
	URL string
}

// Config returns the goauth.DatabaseConfig for this database, for an
// AppConfig of your own.
func (d Database) Config() goauth.DatabaseConfig {
	return goauth.DatabaseConfig{DB: d.DB, Driver: d.Driver}
}

// SQLite returns a database file in the test's temporary directory. It uses
// the SQLite driver your tests import, modernc.org/sqlite or
// github.com/mattn/go-sqlite3.
func SQLite(t testing.TB) Database {
	t.Helper()
	if !sqldriver.IsRegistered("sqlite") && !sqldriver.IsRegistered("sqlite3") {
		t.Fatal(missingDriver("SQLite", "modernc.org/sqlite"))
	}
	driver := sqldriver.ResolveSQLiteName()
	busy := "_pragma=busy_timeout(10000)"
	if driver == "sqlite3" {
		busy = "_busy_timeout=10000"
	}
	dsn, err := sqldriver.SQLiteForeignKeyDSN(driver, filepath.Join(t.TempDir(), "goauth.db")+"?"+busy)
	if err != nil {
		t.Fatalf("goauthtest.SQLite: %v", err)
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatalf("goauthtest.SQLite: %v", err)
	}
	return ready(t, "SQLite", Database{DB: db, Driver: goauth.DriverSQLite, URL: dsn}, nil)
}

// Postgres creates a database on the server at serverURL, applies the go-auth
// schema and drops it when the test ends, so tests never share data and can
// run in parallel. serverURL is any database on that server, in URL or
// key=value form; its role needs permission to create databases.
//
// An empty serverURL fails the test. To run these tests only when a server
// is configured, skip first:
//
//	url := os.Getenv("TEST_POSTGRES_URL")
//	if url == "" {
//		t.Skip("TEST_POSTGRES_URL not set")
//	}
//	db := goauthtest.Postgres(t, url)
func Postgres(t testing.TB, serverURL string) Database {
	t.Helper()
	if serverURL == "" {
		t.Fatal("goauthtest.Postgres: empty server URL; skip the test when no server is configured")
	}
	if _, err := pgx.ParseConfig(serverURL); err != nil {
		t.Fatalf("goauthtest.Postgres: %v", err)
	}
	server, err := sql.Open("pgx", serverURL)
	if err != nil {
		t.Fatalf("goauthtest.Postgres: %v", err)
	}
	name := databaseName()
	destroy := create(t, "Postgres", server, "CREATE DATABASE "+name, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	testURL, err := postgresURL(serverURL, name)
	if err != nil {
		destroy()
		t.Fatalf("goauthtest.Postgres: %v", err)
	}
	db, err := sql.Open("pgx", testURL)
	if err != nil {
		destroy()
		t.Fatalf("goauthtest.Postgres: %v", err)
	}
	return ready(t, "Postgres", Database{DB: db, Driver: goauth.DriverPostgres, URL: testURL}, destroy)
}

// MySQL creates a database on the server at serverURL, applies the go-auth
// schema and drops it when the test ends. serverURL is a go-sql-driver/mysql
// DSN, such as "root:pw@tcp(127.0.0.1:3306)/"; its database name is replaced
// and parseTime=true is added. Its user needs permission to create
// databases. Your tests import the driver, github.com/go-sql-driver/mysql.
// An empty serverURL fails the test, as with Postgres.
func MySQL(t testing.TB, serverURL string) Database {
	t.Helper()
	if serverURL == "" {
		t.Fatal("goauthtest.MySQL: empty server URL; skip the test when no server is configured")
	}
	if !sqldriver.IsRegistered("mysql") {
		t.Fatal(missingDriver("MySQL", "github.com/go-sql-driver/mysql"))
	}
	name := databaseName()
	serverDSN, err := mysqlDSN(serverURL, "")
	if err != nil {
		t.Fatalf("goauthtest.MySQL: %v", err)
	}
	testURL, err := mysqlDSN(serverURL, name)
	if err != nil {
		t.Fatalf("goauthtest.MySQL: %v", err)
	}
	server, err := sql.Open("mysql", serverDSN)
	if err != nil {
		t.Fatalf("goauthtest.MySQL: %v", err)
	}
	destroy := create(t, "MySQL", server, "CREATE DATABASE "+name+" CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci", "DROP DATABASE IF EXISTS "+name)
	db, err := sql.Open("mysql", testURL)
	if err != nil {
		destroy()
		t.Fatalf("goauthtest.MySQL: %v", err)
	}
	return ready(t, "MySQL", Database{DB: db, Driver: goauth.DriverMySQL, URL: testURL}, destroy)
}

// create runs createSQL on server and returns the statement that undoes it.
// Server stays open until destroy runs, because the test database cannot be
// dropped through a connection to itself.
func create(t testing.TB, kind string, server *sql.DB, createSQL, dropSQL string) (destroy func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := server.ExecContext(ctx, createSQL); err != nil {
		_ = server.Close()
		t.Fatalf("goauthtest.%s: create the test database: %v", kind, err)
	}
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := server.ExecContext(ctx, dropSQL); err != nil {
			t.Errorf("goauthtest.%s: drop the test database: %v", kind, err)
		}
		_ = server.Close()
	}
}

// ready applies the go-auth schema and registers cleanup: the connection
// closes before destroy drops the database.
func ready(t testing.TB, kind string, d Database, destroy func()) Database {
	t.Helper()
	t.Cleanup(func() {
		if err := d.DB.Close(); err != nil {
			t.Errorf("goauthtest.%s: close: %v", kind, err)
		}
		if destroy != nil {
			destroy()
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := d.DB.PingContext(ctx); err != nil {
		t.Fatalf("goauthtest.%s: connect: %v", kind, err)
	}
	if _, err := goauth.Migrate(ctx, d.DB, goauth.MigrationOptions{Driver: migrationDriver(d.Driver)}); err != nil {
		t.Fatalf("goauthtest.%s: apply the go-auth schema: %v", kind, err)
	}
	return d
}

func migrationDriver(driver goauth.Driver) string {
	if driver == goauth.DriverSQLite {
		return "sqlite"
	}
	return string(driver)
}

// databaseName is unique per test and safe to use unquoted in SQL.
func databaseName() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return "goauthtest_" + hex.EncodeToString(b[:])
}

// missingDriver names the import a test needs.
func missingDriver(kind, importPath string) string {
	return fmt.Sprintf("goauthtest.%s: no %s driver is registered; import one in your test, for example:\n\n\t_ %q", kind, kind, importPath)
}

// mysqlDSN points a go-sql-driver/mysql DSN at the database name, with
// parseTime=true, keeping every other parameter as written.
func mysqlDSN(dsn, name string) (string, error) {
	base, query, _ := strings.Cut(dsn, "?")
	slash := strings.LastIndex(base, "/")
	if slash < 0 {
		return "", fmt.Errorf("%q has no / before the database name, as in user:password@tcp(host:3306)/", dsn)
	}
	params := []string{"parseTime=true"}
	for _, param := range strings.Split(query, "&") {
		if param != "" && !strings.HasPrefix(param, "parseTime=") {
			params = append(params, param)
		}
	}
	return base[:slash+1] + name + "?" + strings.Join(params, "&"), nil
}

// postgresURL points serverURL at the database name, in whichever form the
// URL was written.
func postgresURL(serverURL, name string) (string, error) {
	if strings.HasPrefix(serverURL, "postgres://") || strings.HasPrefix(serverURL, "postgresql://") {
		u, err := url.Parse(serverURL)
		if err != nil {
			return "", err
		}
		u.Path = "/" + name
		u.RawPath = ""
		return u.String(), nil
	}
	// In key=value form a later key overrides an earlier one.
	return fmt.Sprintf("%s dbname=%s", serverURL, name), nil
}
