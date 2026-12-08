package migrations

import (
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/nazimdjebloun/go-auth/internal/testdb"
)

// Revision 7 only adds verification_tokens indexes. On MySQL it also replaces
// the implicit foreign-key index on user_id, so the cascade is checked too.
func TestTokenIndexUpgradePreservesPopulatedTokens(t *testing.T) {
	driver := testdb.Selected()
	catalog, err := Load(driver)
	if err != nil {
		t.Fatal(err)
	}
	db := testdb.OpenSelected(t)
	opts := Options{Driver: driver}
	if _, err = runCatalog(t.Context(), db, opts, catalogPrefix(t, files, catalog, 6), "apply", 0); err != nil {
		t.Fatal(err)
	}
	store := sqlstore.NewDB(db, driver)
	now := time.Now().UTC().Truncate(time.Second)
	user := "00000000-0000-4000-8000-000000000071"
	older := "00000000-0000-4000-8000-000000000072"
	newer := "00000000-0000-4000-8000-000000000073"
	unowned := "00000000-0000-4000-8000-000000000074"
	expired := "00000000-0000-4000-8000-000000000075"
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := store.ExecContext(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO users (id,email,name,role,created_at,updated_at) VALUES ($1,$2,$3,$4,$5,$6)", user, "token-index@example.test", "Existing", "user", now, now)
	insert := "INSERT INTO verification_tokens (id,user_id,email,token_hash,type,created_at,expires_at,attempts,resend_count) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)"
	exec(insert, older, user, "token-index@example.test", "older-hash", "delete_account", now.Add(-time.Minute), now.Add(time.Hour), 1, 0)
	exec(insert, newer, user, "token-index@example.test", "newer-hash", "delete_account", now, now.Add(time.Hour), 0, 2)
	exec(insert, unowned, nil, "invitee@example.test", "unowned-hash", "invite_verify", now, now.Add(time.Hour), 0, 0)
	exec(insert, expired, user, "token-index@example.test", "expired-hash", "verify_email", now.Add(-2*time.Hour), now.Add(-time.Hour), 0, 0)

	if _, err = Apply(t.Context(), db, opts); err != nil {
		t.Fatal(err)
	}
	if err = Verify(t.Context(), db, opts); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"idx_verification_tokens_user_type_created", "idx_verification_tokens_expires_at"} {
		if !tokenIndexExists(t, store, driver, name) {
			t.Fatalf("index %s missing after upgrade", name)
		}
	}

	tokens := sqlstore.NewTokenRepository(store)
	last, err := tokens.GetLastByUserAndType(t.Context(), user, domain.TokenDeleteAccount)
	if err != nil || last == nil || last.ID != newer || last.TokenHash != "newer-hash" || last.ResendCount != 2 {
		t.Fatalf("latest token after upgrade: %+v %v", last, err)
	}
	if got, err := tokens.GetByID(t.Context(), unowned); err != nil || got == nil || got.UserID != nil || got.TokenHash != "unowned-hash" {
		t.Fatalf("unowned token after upgrade: %+v %v", got, err)
	}
	deleted, err := tokens.DeleteExpiredBatch(t.Context(), now, 10)
	if err != nil || deleted != 1 {
		t.Fatalf("expired batch: deleted %d, %v", deleted, err)
	}
	if got, err := tokens.GetByID(t.Context(), expired); err != nil || got != nil {
		t.Fatalf("expired token remains: %+v %v", got, err)
	}

	exec("DELETE FROM users WHERE id=$1", user)
	var remaining int
	if err = store.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM verification_tokens WHERE user_id IS NOT NULL").Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("cascade after upgrade left %d owned tokens: %v", remaining, err)
	}
	if got, err := tokens.GetByID(t.Context(), unowned); err != nil || got == nil {
		t.Fatalf("unowned token removed by cascade: %v", err)
	}
	if _, err = Apply(t.Context(), db, opts); err != nil {
		t.Fatal("repeat migration", err)
	}
}

func tokenIndexExists(t *testing.T, store *sqlstore.DB, driver, name string) bool {
	t.Helper()
	query := "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND tbl_name='verification_tokens' AND name=$1"
	switch driver {
	case "postgres", "pgx":
		query = "SELECT COUNT(*) FROM pg_indexes WHERE schemaname=current_schema() AND tablename='verification_tokens' AND indexname=$1"
	case "mysql":
		query = "SELECT COUNT(DISTINCT index_name) FROM information_schema.statistics WHERE table_schema=DATABASE() AND table_name='verification_tokens' AND index_name=$1"
	}
	var count int
	if err := store.QueryRowContext(t.Context(), query, name).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count == 1
}
