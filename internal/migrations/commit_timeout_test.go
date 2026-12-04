package migrations

import (
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/internal/testdb"
)

// SQLite writes the whole migration at COMMIT, so the commit gets the
// StatementTimeout every migration statement gets. A fixed five-second
// cleanup budget interrupted it on slow disks and rolled the migration back.
func TestSQLiteCommitUsesStatementTimeout(t *testing.T) {
	db := testdb.Open(t, "sqlite", "")
	catalog, err := Load("sqlite")
	if err != nil {
		t.Fatal(err)
	}
	l, err := acquire(t.Context(), db, catalog, Options{LockTimeout: time.Second, StatementTimeout: time.Nanosecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.close(t.Context(), true); err == nil {
		t.Fatal("COMMIT succeeded although its StatementTimeout had passed; it is not bounded by StatementTimeout")
	}
	l, err = acquire(t.Context(), db, catalog, Options{LockTimeout: time.Second, StatementTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.close(t.Context(), true); err != nil {
		t.Fatalf("COMMIT within its StatementTimeout: %v", err)
	}
}
