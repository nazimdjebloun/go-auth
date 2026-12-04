package sqlstore

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/storage"
)

func TestLikePatternsEscapeWildcards(t *testing.T) {
	for in, want := range map[string]string{
		"plain": "%plain%",
		"a_b":   "%a!_b%",
		"100%":  "%100!%%",
		"a!b":   "%a!!b%",
		"!%_":   "%!!!%!_%",
	} {
		if got := likeContains(in); got != want {
			t.Errorf("likeContains(%q) = %q, want %q", in, got, want)
		}
	}
	if got := likePrefix("a_b"); got != "a!_b%" {
		t.Errorf("likePrefix(a_b) = %q", got)
	}
}

// A search term is matched literally: "_" and "%" used to act as wildcards,
// so "%" matched every user and "a_b" also matched "axb".
func TestUserSearchMatchesWildcardsLiterally(t *testing.T) {
	db := backendDB(t)
	repo := NewUserRepository(db)
	now := time.Now().UTC()
	for _, name := range []string{"a_b", "axb", "100%", "1000", "a!b"} {
		email := name + "@example.com"
		if err := repo.Create(t.Context(), &domain.User{ID: uuid.NewString(), Email: email, Name: name + " user", Role: domain.RoleUser, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}

	for term, want := range map[string]int{"a_b": 1, "100%": 1, "%": 0, "_": 0, "a!b": 1, "ax": 1} {
		search := term
		got, err := repo.Count(t.Context(), storage.UserFilter{Search: &search})
		if err != nil {
			t.Fatalf("Search %q: %v", term, err)
		}
		// PostgreSQL matches a substring; MySQL and SQLite match a prefix.
		// Every term above starts the names it should match, so the counts
		// agree on all three, except "%" and "_" which PostgreSQL finds
		// inside "100%" and "a_b".
		if !db.UsesPositionalParams() && (term == "%" || term == "_") {
			want = 1
		}
		if got != want {
			t.Errorf("Search %q matched %d users, want %d", term, got, want)
		}

		email := term
		got, err = repo.Count(t.Context(), storage.UserFilter{Email: &email})
		if err != nil {
			t.Fatalf("Email %q: %v", term, err)
		}
		wantEmail := map[string]int{"a_b": 1, "100%": 1, "%": 1, "_": 1, "a!b": 1, "ax": 1}[term]
		if got != wantEmail {
			t.Errorf("Email %q matched %d users, want %d", term, got, wantEmail)
		}
	}
}
