package goauth

import (
	"context"
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/nazimdjebloun/go-auth/permission"
)

func testAppPermissionDeclarations() []permission.AppPermission {
	return []permission.AppPermission{
		permission.App("app.posts.delete", "Test permission", ""),
		permission.App("app.posts.read", "Test permission", ""),
		permission.App("app.records.read", "Test permission", ""),
		permission.App("app.uuid.read", "Test permission", ""),
	}
}
func testOrgPermissionDeclarations() []permission.OrgPermission {
	return []permission.OrgPermission{
		permission.Org("org.audit.read", "Test permission", ""),
		permission.Org("org.independent.read", "Test permission", ""),
		permission.Org("org.projects.read", "Test permission", ""),
		permission.Org("org.records.read", "Test permission", ""),
		permission.Org("org.tasks.read", "Test permission", ""),
		permission.Org("org.tasks.write", "Test permission", ""),
	}
}

type testAppDefinitionInput struct {
	Actor                  api.AppPermissionActor
	Key, Name, Description string
}

type testAppPermissionChange struct {
	Actor             api.AppPermissionActor
	PermissionID      string
	ExpectedRevision  uint64
	Name, Description *string
	IsEnabled         *bool
}

func testDeclareAppPermission(ctx context.Context, t *testing.T, fixture any, in testAppDefinitionInput) (*domain.AppPermission, error) {
	t.Helper()
	f := testHTTPFixture(fixture)
	return sqlstore.NewAppPermissionsRepository(f.db).PermissionByKey(ctx, in.Key)
}

func testSetAppPermission(ctx context.Context, t *testing.T, fixture any, in testAppPermissionChange) (*domain.AppPermission, error) {
	t.Helper()
	f := testHTTPFixture(fixture)
	if in.IsEnabled != nil {
		if _, err := f.db.ExecContext(ctx, "UPDATE app_permissions SET is_enabled=$1 WHERE id=$2", *in.IsEnabled, in.PermissionID); err != nil {
			return nil, err
		}
	}
	return sqlstore.NewAppPermissionsRepository(f.db).PermissionByID(ctx, in.PermissionID)
}

type testOrgDefinitionInput struct {
	Actor                  api.OrgPermissionActor
	Key, Name, Description string
}

type testOrgPermissionChange struct {
	Actor             api.OrgPermissionActor
	PermissionID      string
	ExpectedRevision  uint64
	Name, Description *string
	IsEnabled         *bool
}

func testDeclareOrgPermission(ctx context.Context, t *testing.T, fixture any, in testOrgDefinitionInput) (*domain.OrgPermission, error) {
	t.Helper()
	f := testHTTPFixture(fixture)
	return sqlstore.NewOrgPermissionsRepository(f.db).PermissionByKey(ctx, in.Actor.OrgID, in.Key)
}

func testSetOrgPermission(ctx context.Context, t *testing.T, fixture any, in testOrgPermissionChange) (*domain.OrgPermission, error) {
	t.Helper()
	f := testHTTPFixture(fixture)
	if in.IsEnabled != nil {
		if _, err := f.db.ExecContext(ctx, "UPDATE org_permissions SET is_enabled=$1 WHERE id=$2", *in.IsEnabled, in.PermissionID); err != nil {
			return nil, err
		}
	}
	return sqlstore.NewOrgPermissionsRepository(f.db).PermissionByID(ctx, in.Actor.OrgID, in.PermissionID)
}

func testHTTPFixture(f any) appHTTPFixture {
	switch v := f.(type) {
	case appHTTPFixture:
		return v
	case orgPermissionsRegressionFixture:
		return v.appHTTPFixture
	}
	panic("unsupported permission fixture")
}

func testRevokeAppGrants(ctx context.Context, t *testing.T, fixture any, keys []string) (struct{}, error) {
	t.Helper()
	f := testHTTPFixture(fixture)
	for _, key := range keys {
		if _, err := f.db.ExecContext(ctx, `DELETE FROM app_role_permissions WHERE permission_id IN (SELECT id FROM app_permissions WHERE permission_key=$1)`, key); err != nil {
			return struct{}{}, err
		}
	}
	return struct{}{}, nil
}
