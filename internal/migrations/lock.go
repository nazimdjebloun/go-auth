package migrations

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
)

const advisoryKey int64 = 0x676f61757468

// cleanupTimeout bounds restoring session settings and releasing the lock.
const cleanupTimeout = 5 * time.Second

type lease struct {
	conn     *sql.Conn
	dialect  string
	name     string
	acquired bool
	sqliteTx bool
	settings map[string]string
	// commitTimeout bounds the SQLite COMMIT, which writes the whole
	// migration. It is the StatementTimeout, not cleanupTimeout.
	commitTimeout time.Duration
	// cleanupTimeout bounds what close does after the COMMIT. Tests shorten it.
	cleanupTimeout time.Duration
	// afterCommit, when set, runs right after the SQLite COMMIT. Tests use it
	// to stand in for a COMMIT that takes longer than cleanupTimeout.
	afterCommit func()
}

func acquire(ctx context.Context, db *sql.DB, catalog Catalog, options Options) (*lease, error) {
	lockCtx, cancel := context.WithTimeout(ctx, options.LockTimeout)
	defer cancel()
	conn, err := db.Conn(lockCtx)
	if err != nil {
		return nil, acquisitionError(lockCtx, err)
	}
	l := &lease{
		conn: conn, dialect: catalog.Dialect, settings: map[string]string{},
		commitTimeout: options.StatementTimeout, cleanupTimeout: cleanupTimeout,
	}
	success := false
	defer func() {
		if !success {
			_ = l.close(ctx, false)
		}
	}()
	if catalog.Dialect == "mysql" {
		var name sql.NullString
		if err := conn.QueryRowContext(lockCtx, "SELECT DATABASE()").Scan(&name); err != nil {
			return nil, acquisitionError(lockCtx, err)
		}
		if !name.Valid || name.String == "" {
			return nil, fmt.Errorf("goauth: select a MySQL database before migrating")
		}
		digest := sha256.Sum256([]byte(name.String))
		l.name = fmt.Sprintf("goauth:migrate:%x", digest[:24])
	}
	if catalog.Dialect == "sqlite" {
		for _, setting := range []string{"foreign_keys", "busy_timeout"} {
			var value int
			if err := conn.QueryRowContext(lockCtx, "PRAGMA "+setting).Scan(&value); err != nil {
				return nil, acquisitionError(lockCtx, err)
			}
			l.settings[setting] = strconv.Itoa(value)
		}
		foreignKeys := "ON"
		for _, step := range catalog.Migrations {
			if step.SQLiteRebuild {
				foreignKeys = "OFF"
			}
		}
		if _, err := conn.ExecContext(lockCtx, "PRAGMA foreign_keys = "+foreignKeys); err != nil {
			return nil, acquisitionError(lockCtx, err)
		}
		if _, err := conn.ExecContext(lockCtx, "PRAGMA busy_timeout = 0"); err != nil {
			return nil, acquisitionError(lockCtx, err)
		}
	}
	for {
		acquired, err := l.try(lockCtx)
		if err != nil {
			return nil, acquisitionError(lockCtx, err)
		}
		if acquired {
			l.acquired = true
			break
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-lockCtx.Done():
			timer.Stop()
			return nil, acquisitionError(lockCtx, lockCtx.Err())
		case <-timer.C:
		}
	}
	if err := l.configure(ctx, options); err != nil {
		return nil, err
	}
	success = true
	return l, nil
}

// Preparation queries share the acquisition budget. Drivers may return only an
// interruption error, so retain both their cause and the context's identity.
func acquisitionError(ctx context.Context, err error) error {
	cause := errors.Join(err, ctx.Err())
	if errors.Is(cause, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrLockTimeout, cause)
	}
	return cause
}

func (l *lease) try(ctx context.Context) (bool, error) {
	switch l.dialect {
	case "postgres":
		var acquired bool
		err := l.conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", advisoryKey).Scan(&acquired)
		return acquired, err
	case "mysql":
		var acquired sql.NullInt64
		err := l.conn.QueryRowContext(ctx, "SELECT GET_LOCK(?, 0)", l.name).Scan(&acquired)
		if err != nil {
			return false, err
		}
		if !acquired.Valid {
			return false, fmt.Errorf("goauth: MySQL could not acquire the migration lock")
		}
		return acquired.Int64 == 1, nil
	case "sqlite":
		_, err := l.conn.ExecContext(ctx, "BEGIN IMMEDIATE")
		if err != nil {
			var coded interface{ Code() int }
			if errors.As(err, &coded) && (coded.Code()&255 == 5 || coded.Code()&255 == 6) {
				return false, nil
			}
			// mattn/go-sqlite3 exposes a Code field rather than a Code method.
			// Its stable SQLite busy/locked messages cover borrowed sqlite3 pools.
			message := strings.ToLower(err.Error())
			if message == "database is locked" || message == "database table is locked" || message == "database is busy" {
				return false, nil
			}
			return false, err
		}
		l.sqliteTx = true
		return true, nil
	}
	return false, fmt.Errorf("goauth: unsupported migration lock dialect")
}

func (l *lease) configure(ctx context.Context, options Options) error {
	switch l.dialect {
	case "postgres":
		var replicationRole string
		if err := l.conn.QueryRowContext(ctx, "SHOW session_replication_role").Scan(&replicationRole); err != nil {
			return err
		}
		if replicationRole != "origin" {
			return fmt.Errorf("goauth: PostgreSQL migrations require session_replication_role=origin")
		}
		for name, duration := range map[string]time.Duration{
			"lock_timeout": options.LockTimeout, "statement_timeout": options.StatementTimeout,
		} {
			var old string
			if err := l.conn.QueryRowContext(ctx, "SHOW "+name).Scan(&old); err != nil {
				return err
			}
			l.settings[name] = old
			value := strconv.FormatInt(max(1, duration.Milliseconds()), 10) + "ms"
			if _, err := l.conn.ExecContext(ctx, "SELECT set_config($1, $2, false)", name, value); err != nil {
				return err
			}
		}
	case "mysql":
		// The durable started marker depends on autocommit. Enabling it on
		// behalf of a caller could commit unrelated pending work, so reject
		// this unsupported session setting instead of changing it.
		var autocommit int
		if err := l.conn.QueryRowContext(ctx, "SELECT @@SESSION.autocommit").Scan(&autocommit); err != nil {
			return err
		}
		if autocommit != 1 {
			return fmt.Errorf("goauth: MySQL migrations require session autocommit=1")
		}
		var foreignKeys int
		if err := l.conn.QueryRowContext(ctx, "SELECT @@SESSION.foreign_key_checks").Scan(&foreignKeys); err != nil {
			return err
		}
		l.settings["foreign_key_checks"] = strconv.Itoa(foreignKeys)
		if _, err := l.conn.ExecContext(ctx, "SET SESSION foreign_key_checks = 1"); err != nil {
			return err
		}
		var old int64
		if err := l.conn.QueryRowContext(ctx, "SELECT @@SESSION.lock_wait_timeout").Scan(&old); err != nil {
			return err
		}
		l.settings["lock_wait_timeout"] = strconv.FormatInt(old, 10)
		seconds := int64(math.Ceil(options.LockTimeout.Seconds()))
		_, err := l.conn.ExecContext(ctx, "SET SESSION lock_wait_timeout = "+strconv.FormatInt(max(1, seconds), 10))
		return err
	}
	return nil
}

// A session lock must never be returned to a pool still held. Cleanup uses a
// bounded independent context; an uncertain session is discarded physically.
func (l *lease) close(ctx context.Context, commit bool) error {
	var result error
	if l.sqliteTx {
		command := "ROLLBACK"
		if commit {
			command = "COMMIT"
		}
		// SQLite runs the whole migration in this transaction, so COMMIT is
		// where it reaches the disk. On a slow disk that takes longer than
		// cleanupTimeout, and interrupting it rolls the migration back.
		commitCtx, cancelCommit := context.WithTimeout(context.WithoutCancel(ctx), cmp.Or(l.commitTimeout, l.cleanupTimeout))
		_, result = l.conn.ExecContext(commitCtx, command)
		cancelCommit()
		l.sqliteTx = false
		if l.afterCommit != nil {
			l.afterCommit()
		}
	}
	// The cleanup budget starts after the COMMIT: a slow COMMIT that
	// succeeded must not leave the settings restore without time, which
	// reported an uncertain failure for a migration that had committed.
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), l.cleanupTimeout)
	defer cancel()
	for name, value := range l.settings {
		var err error
		switch l.dialect {
		case "postgres":
			_, err = l.conn.ExecContext(cleanupCtx, "SELECT set_config($1, $2, false)", name, value)
		case "mysql":
			_, err = l.conn.ExecContext(cleanupCtx, "SET SESSION "+name+" = "+value)
		case "sqlite":
			_, err = l.conn.ExecContext(cleanupCtx, "PRAGMA "+name+" = "+value)
		}
		result = errors.Join(result, err)
	}
	if l.acquired && l.dialect == "postgres" {
		var unlocked bool
		err := l.conn.QueryRowContext(cleanupCtx, "SELECT pg_advisory_unlock($1)", advisoryKey).Scan(&unlocked)
		if err == nil && !unlocked {
			err = fmt.Errorf("goauth: migration lock ownership was lost")
		}
		result = errors.Join(result, err)
	}
	if l.acquired && l.dialect == "mysql" {
		var unlocked sql.NullInt64
		err := l.conn.QueryRowContext(cleanupCtx, "SELECT RELEASE_LOCK(?)", l.name).Scan(&unlocked)
		if err == nil && (!unlocked.Valid || unlocked.Int64 != 1) {
			err = fmt.Errorf("goauth: migration lock ownership was lost")
		}
		result = errors.Join(result, err)
	}
	if result != nil || !l.acquired {
		// pgx's SQL adapter may borrow from a native pool. Its driver.Close
		// only releases that lease; close the physical pgx connection first
		// so uncertain settings/locks cannot escape into the caller's pool.
		var physicalErr error
		rawErr := l.conn.Raw(func(raw any) error {
			if pg, ok := raw.(*stdlib.Conn); ok {
				physicalErr = pg.Conn().Close(cleanupCtx)
			}
			return driver.ErrBadConn
		})
		if errors.Is(rawErr, driver.ErrBadConn) || errors.Is(rawErr, sql.ErrConnDone) {
			rawErr = nil
		}
		result = errors.Join(result, physicalErr, rawErr)
	}
	closeErr := l.conn.Close()
	if errors.Is(closeErr, sql.ErrConnDone) {
		closeErr = nil // Expected after explicitly discarding the driver connection.
	}
	return errors.Join(result, closeErr)
}
