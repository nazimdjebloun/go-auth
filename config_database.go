package goauth

import (
	"database/sql"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Driver identifies a supported database driver.
type Driver string

// DriverPostgres and the following values identify supported database drivers.
const (
	DriverPostgres Driver = "postgres"
	DriverSQLite   Driver = "sqlite3"
	DriverMySQL    Driver = "mysql"
)

// NoIdleConns is the DatabaseConfig.MaxIdleConns value that keeps no idle
// connections, since 0 selects the default.
const NoIdleConns = -1

// DatabaseConfig configures the database connection.
// Provide exactly one of URL, DB, or Pool. Pool is always PostgreSQL, so
// Driver may be left empty with it. NewConfig rejects unsupported drivers,
// conflicting connection sources, and connection limits on a borrowed DB or
// Pool.
// URL is the preferred option: the library opens, validates, and closes the
// connection automatically.
// New checks connectivity and recorded migration compatibility for every source
// before starting workers. Apply migrations separately before construction.
type DatabaseConfig struct {
	URL    string        // connection string (preferred)
	DB     *sql.DB       // pre-opened *sql.DB (library borrows, does not close)
	Pool   *pgxpool.Pool // pre-opened pgx pool (library borrows, does not close)
	Driver Driver        // DriverPostgres, DriverSQLite, DriverMySQL (required with URL or DB; defaults to DriverPostgres with Pool)

	// Limits apply only to URL-created databases. A borrowed DB or Pool keeps
	// its own settings, so NewConfig rejects limits set alongside one.
	MaxOpenConns    int           // 0 defaults to 25 (PostgreSQL/MySQL), 1 (SQLite)
	MaxIdleConns    int           // 0 defaults to min(2, MaxOpenConns); NoIdleConns keeps none
	ConnMaxLifetime time.Duration // 0 disables lifetime-based recycling
	ConnMaxIdleTime time.Duration // 0 disables idle-time recycling

	opened bool // internal — owns the SQL handle, including a borrowed-pool adapter
}

func (c *Config) validateDatabase() []error {
	db := c.app.Database
	var errs []error
	if _, _, err := db.connectionLimits(); err != nil {
		errs = append(errs, err)
	}
	switch db.Driver {
	case "":
		errs = append(errs, configIssue("App.Database.Driver", ConfigRequired, "required; use DriverPostgres, DriverSQLite or DriverMySQL"))
	case DriverPostgres, DriverSQLite, DriverMySQL:
	default:
		errs = append(errs, configIssue("App.Database.Driver", ConfigUnsupported,
			"is not supported; use DriverPostgres, DriverSQLite or DriverMySQL",
		))
	}
	var sources int
	if db.URL != "" {
		sources++
	}
	if db.DB != nil {
		sources++
	}
	if db.Pool != nil {
		sources++
	}
	switch sources {
	case 0:
		errs = append(errs, configIssue("App.Database", ConfigRequired, "requires one of URL, DB or Pool, e.g. goauth.DatabaseConfig{Driver: goauth.DriverSQLite, URL: \"file:app.db\"}"))
	case 1:
	default:
		errs = append(errs, configIssue(
			"App.Database", ConfigConflict,
			"must set exactly one of URL, DB or Pool",
		))
	}
	if db.Pool != nil && db.Driver != DriverPostgres {
		errs = append(errs, configIssue("App.Database.Pool", ConfigConflict, "requires Driver: DriverPostgres"))
	}
	errs = append(errs, db.borrowedLimitIssues()...)
	return errs
}

// borrowedLimitIssues reports connection limits set alongside a borrowed DB or
// Pool: they would be silently ignored, since go-auth does not reconfigure a
// handle it does not own.
func (c DatabaseConfig) borrowedLimitIssues() []error {
	var source, where string
	switch {
	case c.Pool != nil:
		source, where = "Pool", "set it on the pgxpool.Config before opening the pool"
	case c.DB != nil:
		source, where = "DB", "set it on the *sql.DB before passing it"
	default:
		return nil
	}
	var errs []error
	for _, limit := range []struct {
		name string
		set  bool
	}{
		{"MaxOpenConns", c.MaxOpenConns != 0},
		{"MaxIdleConns", c.MaxIdleConns != 0},
		{"ConnMaxLifetime", c.ConnMaxLifetime != 0},
		{"ConnMaxIdleTime", c.ConnMaxIdleTime != 0},
	} {
		if limit.set {
			errs = append(errs, configIssue("App.Database."+limit.name, ConfigConflict,
				"applies only to URL and would be ignored with a borrowed "+source+"; "+where))
		}
	}
	return errs
}

// applyDatabaseDefaults selects DriverPostgres for a pgx pool, the only driver
// a pool can be.
func (c *Config) applyDatabaseDefaults() {
	if c.app.Database.Pool != nil && c.app.Database.Driver == "" {
		c.app.Database.Driver = DriverPostgres
	}
}

// connectionLimits resolves defaults without mutating caller configuration.
func (c DatabaseConfig) connectionLimits() (int, int, error) {
	var errs []error
	open := c.MaxOpenConns
	if open == 0 {
		open = 25
		if c.Driver == DriverSQLite {
			open = 1
		}
	}
	idle := min(2, open)
	switch {
	case c.MaxIdleConns == NoIdleConns:
		idle = 0
	case c.MaxIdleConns != 0:
		idle = c.MaxIdleConns
	}
	if open < 1 {
		errs = append(errs, configIssue("App.Database.MaxOpenConns", ConfigRange,
			"must not be negative"))
	}
	if idle < 0 || (open > 0 && idle > open) {
		errs = append(errs, configIssue("App.Database.MaxIdleConns", ConfigRange,
			"must be between 1 and MaxOpenConns, or goauth.NoIdleConns to keep none"))
	}
	if c.ConnMaxLifetime < 0 {
		errs = append(errs, configIssue("App.Database.ConnMaxLifetime", ConfigRange,
			"must not be negative"))
	}
	if c.ConnMaxIdleTime < 0 {
		errs = append(errs, configIssue("App.Database.ConnMaxIdleTime", ConfigRange,
			"must not be negative"))
	}
	if err := joinConfigIssues(errs...); err != nil {
		return 0, 0, err
	}
	return open, idle, nil
}
func (c DatabaseConfig) applyConnectionLimits(db *sql.DB) error {
	open, idle, err := c.connectionLimits()
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(open)
	db.SetMaxIdleConns(idle)
	db.SetConnMaxLifetime(c.ConnMaxLifetime)
	db.SetConnMaxIdleTime(c.ConnMaxIdleTime)
	return nil
}
