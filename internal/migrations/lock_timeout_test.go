package migrations

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"modernc.org/sqlite"
)

// Force expiry at every preparation stage, including drivers that return an
// opaque interruption instead of ctx.Err(). No permission-sync code is involved.
func TestMigrationLockTimeoutDuringPreparation(t *testing.T) {
	for _, target := range []string{"PRAGMA foreign_keys", "PRAGMA busy_timeout", "PRAGMA foreign_keys =", "PRAGMA busy_timeout = 0", "BEGIN IMMEDIATE"} {
		t.Run(target, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				db := sql.OpenDB(&timeoutConnector{target: target})
				t.Cleanup(func() { _ = db.Close() })
				catalog, err := Load("sqlite")
				if err != nil {
					t.Fatal(err)
				}
				_, err = acquire(t.Context(), db, catalog, Options{LockTimeout: time.Hour, StatementTimeout: time.Second})
				if !errors.Is(err, ErrLockTimeout) || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, errDriverInterrupted) {
					t.Fatalf("acquisition deadline lost its error identity: %v", err)
				}
			})
		})
	}
}

func TestMigrationLockCancellationAndDriverFailure(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(map[bool]string{false: "driver failure", true: "parent cancellation"}[canceled], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			connector := &timeoutConnector{target: "PRAGMA foreign_keys", failImmediately: true}
			if canceled {
				connector.cancel = cancel
			}
			db := sql.OpenDB(connector)
			t.Cleanup(func() { _ = db.Close() })
			catalog, err := Load("sqlite")
			if err != nil {
				t.Fatal(err)
			}
			_, err = acquire(ctx, db, catalog, Options{LockTimeout: time.Second, StatementTimeout: time.Second})
			if !errors.Is(err, errDriverInterrupted) || errors.Is(err, ErrLockTimeout) {
				t.Fatalf("unrelated failure mislabeled a timeout: %v", err)
			}
			if canceled && !errors.Is(err, context.Canceled) {
				t.Fatalf("parent cancellation lost: %v", err)
			}
		})
	}
}

var errDriverInterrupted = errors.New("injected driver interruption")

type timeoutConnector struct {
	target          string
	failImmediately bool
	cancel          context.CancelFunc
}

func (c *timeoutConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.Driver().Open(":memory:")
	if err != nil {
		return nil, err
	}
	return &timeoutConn{Conn: conn, probe: c}, nil
}
func (*timeoutConnector) Driver() driver.Driver { return &sqlite.Driver{} }

type timeoutConn struct {
	driver.Conn
	probe *timeoutConnector
	fired bool
}

func (c *timeoutConn) interrupt(ctx context.Context, query string) error {
	if c.fired {
		return nil
	}
	matches := query == c.probe.target || (c.probe.target == "PRAGMA foreign_keys =" && strings.HasPrefix(query, c.probe.target))
	if !matches {
		return nil
	}
	c.fired = true
	if c.probe.cancel != nil {
		c.probe.cancel()
	}
	if !c.probe.failImmediately {
		<-ctx.Done()
	}
	return errDriverInterrupted
}
func (c *timeoutConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := c.interrupt(ctx, query); err != nil {
		return nil, err
	}
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}
func (c *timeoutConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := c.interrupt(ctx, query); err != nil {
		return nil, err
	}
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}
