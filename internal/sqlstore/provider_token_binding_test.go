package sqlstore

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/crypto"
)

// A stored provider token is bound to its row: copying one account's
// ciphertext into another row must not decrypt to the first account's token.
func TestProviderTokenCiphertextDoesNotDecryptInAnotherRow(t *testing.T) {
	db := backendDB(t)
	enc, err := crypto.NewEncryptor(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	repo := NewProviderAccountRepository(db)
	repo.WithDecryptor(enc.DecryptBound)
	now := time.Now().UTC().Truncate(time.Second)

	create := func(providerUserID, access string) {
		t.Helper()
		sealed, err := enc.EncryptBound(access, crypto.ProviderTokenBinding(crypto.ProviderAccessToken, "github", providerUserID))
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.Create(t.Context(), &domain.ProviderAccount{ID: uuid.NewString(), UserID: backendUser(t, db), Provider: "github",
			ProviderUserID: providerUserID, AccessToken: sealed, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	create("victim", "victim-access-token")
	create("attacker", "attacker-access-token")

	got, err := repo.GetByProvider(t.Context(), "github", "victim")
	if err != nil || got == nil || got.AccessToken != "victim-access-token" {
		t.Fatalf("victim's own token: %+v, %v", got, err)
	}

	// Read then write: MySQL refuses an UPDATE whose subquery reads the
	// table being updated (error 1093).
	var victimCiphertext string
	if err := db.QueryRowContext(t.Context(),
		"SELECT access_token FROM provider_accounts WHERE provider_user_id = $1", "victim").Scan(&victimCiphertext); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(),
		"UPDATE provider_accounts SET access_token = $1 WHERE provider_user_id = $2",
		victimCiphertext, "attacker"); err != nil {
		t.Fatal(err)
	}
	got, err = repo.GetByProvider(t.Context(), "github", "attacker")
	if err != nil || got == nil {
		t.Fatalf("attacker row: %+v, %v", got, err)
	}
	if got.AccessToken == "victim-access-token" {
		t.Fatal("a ciphertext moved into another row decrypted to the original account's token")
	}

	accounts, err := repo.ListByUserID(t.Context(), got.UserID)
	if err != nil || len(accounts) != 1 || accounts[0].AccessToken == "victim-access-token" {
		t.Fatalf("ListByUserID decrypted a moved ciphertext: %+v, %v", accounts, err)
	}
}
