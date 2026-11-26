package goauth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/nazimdjebloun/go-auth/internal/migrations"
)

// MigrationCatalog describes the immutable published auth migrations.
type MigrationCatalog = migrations.Catalog

// Migration describes one published migration and its verification metadata.
type Migration = migrations.Step

// MigrationRetryPolicy describes published data checks and recovery instructions.
type MigrationRetryPolicy = migrations.RetryPolicy

// MigrationOptions configures the separate runner. Database ownership stays
// with the caller; zero timeouts select the documented execution defaults.
type MigrationOptions = migrations.Options

// MigrationStatus reports recorded history, pending steps and incomplete state.
type MigrationStatus = migrations.Status

// MigrationRecord distinguishes executed migrations and adopted baselines.
type MigrationRecord = migrations.Record

// MigrationError identifies a dialect, migration, phase and uncertain outcome.
type MigrationError = migrations.Error

// BaselineAdoptionOptions requests adoption of one supported, verified schema.
type BaselineAdoptionOptions struct {
	MigrationOptions
	BaselineRevision int64
}

// MigrationRepairOptions identifies the incomplete step whose complete
// postconditions must be verified before updating the journal.
type MigrationRepairOptions struct {
	MigrationOptions
	MigrationID int64
}

// MigrationRetryOptions identifies one incomplete upgrade to replay after
// verifying its published retry policy and the previous completed schema.
type MigrationRetryOptions struct {
	MigrationOptions
	MigrationID int64
}

// Deployment sentinels support errors.Is; they are separate from AuthError.
var (
	ErrUntrackedSchema           = migrations.ErrUntracked
	ErrDirtyMigration            = migrations.ErrDirty
	ErrIncompatibleSchema        = migrations.ErrIncompatible
	ErrSchemaDrift               = migrations.ErrDrift
	ErrMigrationLockTimeout      = migrations.ErrLockTimeout
	ErrUnknownMigrationHistory   = migrations.ErrUnknownHistory
	ErrMigrationChecksum         = migrations.ErrChecksum
	ErrMigrationPrecondition     = migrations.ErrPrecondition
	ErrMigrationRetryUnsupported = migrations.ErrRetryUnsupported
	// ErrSchemaNotInstalled reports a database with no auth migration history
	// and none of the auth objects: run Migrate first. It also matches
	// ErrUntrackedSchema, which additionally covers pre-existing auth objects.
	ErrSchemaNotInstalled = migrations.ErrNotInstalled
)

// startupSchemaError explains a failed startup compatibility check in terms of
// the command that resolves it. The message replaces the layered migration
// diagnostic; the original error stays reachable through errors.Is/As,
// including *MigrationError.
type startupSchemaError struct {
	message string
	cause   error
}

func (e *startupSchemaError) Error() string { return e.message }

func (e *startupSchemaError) Unwrap() error { return e.cause }

func newStartupSchemaError(driver string, err error) error {
	// The CLI takes dialect names (sqlite), not database/sql driver names (sqlite3).
	dialect, baseline := driver, int64(1)
	if catalog, loadErr := migrations.Load(driver); loadErr == nil {
		dialect, baseline = catalog.Dialect, catalog.BootstrapRevision
	}
	command := func(subcommand string) string {
		return fmt.Sprintf("go tool goauth migrate%s --driver %s --dsn \"$DATABASE_URL\"", subcommand, dialect)
	}
	var reserved *migrations.ReservedObjectError
	var message string
	switch {
	case errors.Is(err, ErrSchemaNotInstalled):
		message = "goauth: the database has no go-auth schema yet, and go-auth does not create it implicitly. Apply it before starting:\n\n\t" +
			command("") + "\n\nor call goauth.Migrate from a deployment step."
	case errors.As(err, &reserved):
		message = fmt.Sprintf("goauth: the database already contains %q, an object go-auth creates, but has no go-auth migration history.\n\n"+
			"If this is a go-auth installation created before migration tracking, validate and record it:\n\n\t%s\n\n"+
			"Otherwise point go-auth at a database without conflicting objects.",
			reserved.Name, command(fmt.Sprintf(" adopt --baseline %d", baseline)))
	case errors.Is(err, ErrUntrackedSchema):
		message = "goauth: the database has a go-auth migration journal with no recorded history. Inspect it before continuing:\n\n\t" +
			command(" status")
	case errors.Is(err, ErrDirtyMigration):
		message = "goauth: a go-auth migration did not complete, so startup is refused. Inspect the incomplete step:\n\n\t" +
			command(" status") + "\n\nthen repair or retry it as described in the migration guide's recovery section."
	case errors.Is(err, ErrIncompatibleSchema):
		message = fmt.Sprintf("goauth: the database schema does not match this go-auth release (%v).\n\n"+
			"After upgrading go-auth, apply the pending migrations:\n\n\t%s\n\n"+
			"If a newer go-auth release already migrated this database, deploy that release instead.", err, command(""))
	default:
		message = fmt.Sprintf("goauth: startup schema compatibility: %v\n\nInspect the recorded history before continuing:\n\n\t%s", err, command(" status"))
	}
	return &startupSchemaError{message: message, cause: err}
}

// GetMigrationCatalog returns a validated, independently owned catalog copy.
func GetMigrationCatalog(driver string) (MigrationCatalog, error) {
	return migrations.Load(driver)
}

// ExportSchema writes auth.schema.sql, reference.md and the published catalog
// under directory. It does not inspect or modify a database.
func ExportSchema(driver, directory string) error {
	return migrations.Export(driver, directory)
}

// Migrate explicitly installs or upgrades auth objects using the embedded
// catalog. Stop auth traffic/workers first. New never calls this function.
func Migrate(ctx context.Context, db *sql.DB, options MigrationOptions) (MigrationStatus, error) {
	return migrations.Apply(ctx, db, options)
}

// AdoptSchema validates a supported untracked baseline without replaying DDL.
func AdoptSchema(ctx context.Context, db *sql.DB, options BaselineAdoptionOptions) (MigrationStatus, error) {
	return migrations.Adopt(ctx, db, options.MigrationOptions, options.BaselineRevision)
}

// RepairMigration verifies all schema and data postconditions before marking
// the specified incomplete step complete. It does not execute migration SQL.
func RepairMigration(ctx context.Context, db *sql.DB, options MigrationRepairOptions) (MigrationStatus, error) {
	return migrations.RepairComplete(ctx, db, options.MigrationOptions, options.MigrationID)
}

// RetryMigration verifies the exact incomplete upgrade's starting conditions,
// then replays its original SQL without replacing history. Later steps remain
// pending. Only published, nontransactional retry policies are supported.
func RetryMigration(ctx context.Context, db *sql.DB, options MigrationRetryOptions) (MigrationStatus, error) {
	return migrations.Retry(ctx, db, options.MigrationOptions, options.MigrationID)
}

// GetMigrationStatus reads history without creating metadata or executing DDL.
func GetMigrationStatus(ctx context.Context, db *sql.DB, driver string) (MigrationStatus, error) {
	return migrations.Inspect(ctx, db, driver)
}

// CheckSchema checks recorded compatibility only. Use VerifySchema at deployment
// to detect structural drift. The supplied context controls the check's timeout.
func CheckSchema(ctx context.Context, db *sql.DB, driver string) error {
	return migrations.Check(ctx, db, driver)
}

// VerifySchema checks the tracked target's columns, constraints, indexes,
// collations and data postconditions under migration serialization.
func VerifySchema(ctx context.Context, db *sql.DB, options MigrationOptions) error {
	return migrations.Verify(ctx, db, options)
}
