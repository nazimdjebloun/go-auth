package permissioncatalog_test

import (
	"testing"

	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/internal/service"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/nazimdjebloun/go-auth/internal/testdb"
	"github.com/nazimdjebloun/go-auth/permission"
)

func TestPermissionLibraryUpgradeInstallsNewBuiltin(t *testing.T) {
	raw := testdb.OpenSelected(t)
	testdb.Apply(t, raw)
	db := sqlstore.NewDB(raw, testdb.Driver(raw))
	current, err := permissioncatalog.FromConfig([]permission.AppPermission{permission.App("business.reports.read", "Reports", "").DefaultFor(permission.AppUser)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const introduced = "goauth.app.stats.read"
	old := permissioncatalog.PreviousLibrarySnapshot(current, introduced)
	users := sqlstore.NewUserRepository(db)
	store := sqlstore.NewPermissionCatalogRepository(db)
	repo := sqlstore.NewAppPermissionsRepository(db)
	if err := service.NewPermissionSyncService(users, store, old).SyncPermissions(t.Context()); err != nil {
		t.Fatal(err)
	}
	if row, err := repo.PermissionByKey(t.Context(), introduced); err != nil || row != nil {
		t.Fatalf("old release already installed new builtin: %+v %v", row, err)
	}
	before, err := repo.PermissionByKey(t.Context(), "business.reports.read")
	if err != nil || before == nil {
		t.Fatalf("missing developer declaration: %+v %v", before, err)
	}
	if err := service.NewPermissionSyncService(users, store, current).SyncPermissions(t.Context()); err != nil {
		t.Fatal(err)
	}
	if row, err := repo.PermissionByKey(t.Context(), introduced); err != nil || row == nil {
		t.Fatalf("library upgrade skipped new builtin: %+v %v", row, err)
	}
	after, err := repo.PermissionByKey(t.Context(), "business.reports.read")
	if err != nil || after.ID != before.ID || after.Revision != before.Revision {
		t.Fatalf("unchanged developer row modified: %+v %v", after, err)
	}
}
