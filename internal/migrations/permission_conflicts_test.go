package migrations

import (
	"testing"

	"github.com/nazimdjebloun/go-auth/internal/testdb"
)

func TestPermissionReconciliationLiteral(t *testing.T) {
	db := testdb.OpenSelected(t)
	dialect := testdb.Driver(db)
	for _, test := range []struct{ name, key string }{
		{"ordinary", "org.projects.read"},
		{"quote", "org.projects.'read"},
		{"backslash quote", "org.projects.\\'read"},
		{"unicode", "org.projects.é"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var actual string
			if err := db.QueryRowContext(t.Context(), "SELECT "+permissionKeyLiteral(dialect, test.key)).Scan(&actual); err != nil || actual != test.key {
				t.Fatalf("literal roundtrip=%q want=%q err=%v", actual, test.key, err)
			}
		})
	}
}
