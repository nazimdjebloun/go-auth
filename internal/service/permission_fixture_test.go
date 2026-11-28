package service

import (
	"context"
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/nazimdjebloun/go-auth/permission"
)

type testAppDefinitionInput struct {
	Actor                  api.AppPermissionActor
	Key, Name, Description string
}
type testOrgDefinitionInput struct {
	Actor                  api.OrgPermissionActor
	Key, Name, Description string
}
type testAppPermissionChange struct {
	Actor             api.AppPermissionActor
	PermissionID      string
	ExpectedRevision  uint64
	IsEnabled         *bool
	Name, Description *string
}
type testOrgPermissionChange struct {
	Actor             api.OrgPermissionActor
	PermissionID      string
	ExpectedRevision  uint64
	IsEnabled         *bool
	Name, Description *string
}

func extendTestCatalog[P interface {
	permission.AppPermission | permission.OrgPermission
}](t *testing.T, c *permissioncatalog.Catalog, declaration P) *permissioncatalog.Catalog {
	t.Helper()
	var p permissioncatalog.Definition
	switch value := any(declaration).(type) {
	case permission.AppPermission:
		p = permissioncatalog.FromApp(value)
	case permission.OrgPermission:
		p = permissioncatalog.FromOrg(value)
	}
	declared := []permissioncatalog.Definition{}
	for _, old := range c.Entries() {
		if len(old.Key) >= 7 && old.Key[:7] == "goauth." {
			continue
		}
		if old.Scope == p.Scope && old.Key == p.Key {
			continue
		}
		declared = append(declared, old)
	}
	declared = append(declared, p)
	out, err := permissioncatalog.New(declared)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func testDeclareAppPermission(ctx context.Context, t *testing.T, f appFixture, in testAppDefinitionInput) (*domain.AppPermission, error) {
	t.Helper()
	f.s.config.Catalog = extendTestCatalog(t, f.s.config.Catalog, permission.App(in.Key, in.Name, in.Description))
	if err := NewPermissionSyncService(f.s.users, sqlstore.NewPermissionCatalogRepository(f.db), f.s.config.Catalog).SyncPermissions(ctx); err != nil {
		return nil, err
	}
	return f.repo.PermissionByKey(ctx, in.Key)
}
func testDeclareOrgPermission(ctx context.Context, t *testing.T, f orgPermissionFixture, in testOrgDefinitionInput) (*domain.OrgPermission, error) {
	t.Helper()
	f.s.config.Catalog = extendTestCatalog(t, f.s.config.Catalog, permission.Org(in.Key, in.Name, in.Description))
	if err := NewPermissionSyncService(f.s.users, sqlstore.NewPermissionCatalogRepository(f.db), f.s.config.Catalog).SyncPermissions(ctx); err != nil {
		return nil, err
	}
	return f.repo.PermissionByKey(ctx, in.Actor.OrgID, in.Key)
}
func testSetAppPermission(ctx context.Context, t *testing.T, f appFixture, in testAppPermissionChange) (*domain.AppPermission, error) {
	t.Helper()
	if _, err := f.db.ExecContext(ctx, `UPDATE app_permissions SET is_enabled=$1 WHERE id=$2`, *in.IsEnabled, in.PermissionID); err != nil {
		return nil, err
	}
	return f.repo.PermissionByID(ctx, in.PermissionID)
}
func testSetOrgPermission(ctx context.Context, t *testing.T, f orgPermissionFixture, in testOrgPermissionChange) (*domain.OrgPermission, error) {
	t.Helper()
	if _, err := f.db.ExecContext(ctx, `UPDATE org_permissions SET is_enabled=$1 WHERE id=$2`, *in.IsEnabled, in.PermissionID); err != nil {
		return nil, err
	}
	return f.repo.PermissionByID(ctx, in.Actor.OrgID, in.PermissionID)
}

func testRevokeOrgGrants(ctx context.Context, t *testing.T, f orgPermissionFixture, keys []string) (struct{}, error) {
	t.Helper()
	for _, key := range keys {
		if _, err := f.db.ExecContext(ctx, `DELETE FROM org_role_permissions WHERE org_id=$1 AND permission_id IN (SELECT id FROM org_permissions WHERE permission_key=$2)`, f.owner.OrgID, key); err != nil {
			return struct{}{}, err
		}
	}
	return struct{}{}, nil
}
