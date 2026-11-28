package service

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/nazimdjebloun/go-auth/internal/storage"
	"github.com/nazimdjebloun/go-auth/internal/testdb"
	"github.com/nazimdjebloun/go-auth/permission"
)

func TestPermissionSyncIdempotenceAndReappearance(t *testing.T) {
	f := newAppFixture(t)
	ctx := t.Context()
	p := permission.App("app.projects.read", "Read projects", "First description")
	c := extendTestCatalog(t, f.s.config.Catalog, p)
	f.s.config.Catalog = c
	syncer := NewPermissionSyncService(f.users, sqlstore.NewPermissionCatalogRepository(f.db), c)
	if err := syncer.SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	before, err := f.repo.PermissionByKey(ctx, p.Key)
	if err != nil {
		t.Fatal(err)
	}
	role := f.role(t, "reader", p.Key)
	actor := f.account(t)
	f.assign(t, actor, role)
	for range 2 {
		if err := syncer.SyncPermissions(ctx); err != nil {
			t.Fatal(err)
		}
	}
	after, err := f.repo.PermissionByKey(ctx, p.Key)
	if err != nil || before.ID != after.ID || before.Revision != after.Revision || !before.UpdatedAt.Equal(after.UpdatedAt) {
		t.Fatalf("non-idempotent sync: before=%+v after=%+v err=%v", before, after, err)
	}
	f.s.config.Catalog = permissioncatalog.Default()
	var logged bytes.Buffer
	f.s.config.Logger = slog.New(slog.NewTextHandler(&logged, nil))
	f.allowed(t, actor, p.Key, false)
	f.allowed(t, f.admin, p.Key, false)
	if !strings.Contains(logged.String(), "not registered") {
		t.Fatalf("missing loud diagnostic: %s", logged.String())
	}
	if err := NewPermissionSyncService(f.users, sqlstore.NewPermissionCatalogRepository(f.db), f.s.config.Catalog).SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	keys, err := f.repo.RoleGrantKeys(ctx, role.ID)
	if err != nil || !slices.Contains(keys, p.Key) {
		t.Fatalf("undeclared grant lost: %v %v", keys, err)
	}
	listed, err := f.s.ListPermissions(ctx, api.ListAppPermissionsInput{Actor: f.admin, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range listed {
		if row.Key == p.Key {
			found = true
			if row.IsDeclared {
				t.Fatal("undeclared row reported active")
			}
		}
	}
	if !found {
		t.Fatal("undeclared row hidden")
	}
	if _, err := f.s.CreateRole(ctx, api.CreateAppRoleInput{Actor: f.admin, Slug: "cannot-add", Name: "Cannot add", PermissionKeys: []string{p.Key}}); !errors.Is(err, domain.ErrAppPermissionNotFound) {
		t.Fatalf("new undeclared grant accepted: %v", err)
	}
	f.s.config.Catalog = c
	if err := syncer.SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	f.allowed(t, actor, p.Key, true)
	retained, err := f.repo.PermissionByKey(ctx, p.Key)
	if err != nil || retained.ID != before.ID {
		t.Fatal("reappearance replaced identity", err)
	}
	if _, err := f.db.ExecContext(ctx, `UPDATE app_permissions SET is_enabled=false WHERE id=$1`, before.ID); err != nil {
		t.Fatal(err)
	}
	p.Name = "Renamed display"
	p.Description = "Code owns metadata"
	f.s.config.Catalog = extendTestCatalog(t, c, p)
	if err := NewPermissionSyncService(f.users, sqlstore.NewPermissionCatalogRepository(f.db), f.s.config.Catalog).SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	retained, err = f.repo.PermissionByKey(ctx, p.Key)
	if err != nil || retained.IsEnabled || retained.Name != p.Name || retained.ID != before.ID {
		t.Fatalf("metadata/operational state: %+v %v", retained, err)
	}
	p.Name = "renamed display"
	f.s.config.Catalog = extendTestCatalog(t, f.s.config.Catalog, p)
	previousRevision := retained.Revision
	if err := NewPermissionSyncService(f.users, sqlstore.NewPermissionCatalogRepository(f.db), f.s.config.Catalog).SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	retained, err = f.repo.PermissionByKey(ctx, p.Key)
	if err != nil || retained.Revision != previousRevision+1 || retained.Name != p.Name {
		t.Fatalf("case-only metadata update: %+v %v", retained, err)
	}
	f.allowed(t, f.admin, p.Key, false)
}

func TestPermissionDefaultsOnceAndNewOrganizations(t *testing.T) {
	f := newOrgPermissionFixture(t)
	ctx := t.Context()
	member := f.member(t, domain.OrgRoleMember)
	p := permission.Org("org.projects.read", "Read projects", "").DefaultFor(permission.OrgAdmin, permission.OrgMember)
	f.s.config.Catalog = extendTestCatalog(t, f.s.config.Catalog, p)
	syncer := NewPermissionSyncService(f.s.users, sqlstore.NewPermissionCatalogRepository(f.db), f.s.config.Catalog)
	before, err := f.repo.RoleBySlug(ctx, f.owner.OrgID, "member")
	if err != nil {
		t.Fatal(err)
	}
	if err := syncer.SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := f.repo.RoleBySlug(ctx, f.owner.OrgID, "member")
	if err != nil || after.Revision != before.Revision {
		t.Fatal("sync changed role revision", err)
	}
	f.allowed(t, member, p.Key, true)
	keys, err := f.repo.RoleGrantKeys(ctx, f.owner.OrgID, after.ID)
	if err != nil {
		t.Fatal(err)
	}
	keys = slices.DeleteFunc(keys, func(k string) bool { return k == p.Key })
	updated, err := f.s.SetRolePermissions(ctx, api.SetOrgRolePermissionsInput{Actor: f.owner, RoleID: after.ID, ExpectedRevision: after.Revision, PermissionKeys: keys})
	if err != nil {
		t.Fatal(err)
	}
	// Another process/binary uses an independent service instance and the same DB.
	other := sqlstore.NewDB(testdb.SecondPool(t, f.db.DB), f.db.Driver())
	if err := NewPermissionSyncService(sqlstore.NewUserRepository(other), sqlstore.NewPermissionCatalogRepository(other), f.s.config.Catalog).SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	f.allowed(t, member, p.Key, false)
	after, err = f.repo.RoleBySlug(ctx, f.owner.OrgID, "member")
	if err != nil || after.Revision != updated.Revision {
		t.Fatal("re-sync changed role revision", err)
	}
	org, err := f.org.CreateOrg(ctx, api.CreateOrgInput{OwnerID: f.owner.UserID, Name: "New", Slug: uuid.NewString()})
	if err != nil {
		t.Fatal(err)
	}
	newRole, err := f.repo.RoleBySlug(ctx, org.ID, "member")
	if err != nil {
		t.Fatal(err)
	}
	keys, err = f.repo.RoleGrantKeys(ctx, org.ID, newRole.ID)
	if err != nil || !slices.Contains(keys, p.Key) || newRole.Revision != 1 {
		t.Fatalf("new org defaults: %v %+v %v", keys, newRole, err)
	}
	// Adding DefaultFor changes future org creation, never existing grants.
	late := permission.Org("org.projects.late", "Late", "")
	f.s.config.Catalog = extendTestCatalog(t, f.s.config.Catalog, late)
	if err := NewPermissionSyncService(f.s.users, sqlstore.NewPermissionCatalogRepository(f.db), f.s.config.Catalog).SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	f.s.config.Catalog = extendTestCatalog(t, f.s.config.Catalog, late.DefaultFor(permission.OrgMember))
	if err := NewPermissionSyncService(f.s.users, sqlstore.NewPermissionCatalogRepository(f.db), f.s.config.Catalog).SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	org, err = f.org.CreateOrg(ctx, api.CreateOrgInput{OwnerID: f.owner.UserID, Name: "Later", Slug: uuid.NewString()})
	if err != nil {
		t.Fatal(err)
	}
	newRole, err = f.repo.RoleBySlug(ctx, org.ID, "member")
	if err != nil {
		t.Fatal(err)
	}
	keys, err = f.repo.RoleGrantKeys(ctx, org.ID, newRole.ID)
	if err != nil || !slices.Contains(keys, late.Key) {
		t.Fatalf("late defaults absent for new org: %v %v", keys, err)
	}
	// Removing a declaration's default stops future orgs without altering any
	// existing role or restoring the first owner's revocation.
	f.s.config.Catalog = extendTestCatalog(t, extendTestCatalog(t, f.s.config.Catalog, p.DefaultFor()), late)
	if err := NewPermissionSyncService(f.s.users, sqlstore.NewPermissionCatalogRepository(f.db), f.s.config.Catalog).SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	newest, err := f.org.CreateOrg(ctx, api.CreateOrgInput{OwnerID: f.owner.UserID, Name: "Removed", Slug: uuid.NewString()})
	if err != nil {
		t.Fatal(err)
	}
	newestRole, err := f.repo.RoleBySlug(ctx, newest.ID, "member")
	if err != nil {
		t.Fatal(err)
	}
	newestKeys, err := f.repo.RoleGrantKeys(ctx, newest.ID, newestRole.ID)
	if err != nil || slices.Contains(newestKeys, p.Key) || slices.Contains(newestKeys, late.Key) {
		t.Fatalf("removed defaults reached new org: %v %v", newestKeys, err)
	}
	existingKeys, err := f.repo.RoleGrantKeys(ctx, org.ID, newRole.ID)
	if err != nil || !slices.Contains(existingKeys, late.Key) {
		t.Fatalf("removal rewrote existing org: %v %v", existingKeys, err)
	}
	original, err := f.repo.RoleGrantKeys(ctx, f.owner.OrgID, after.ID)
	if err != nil || slices.Contains(original, p.Key) || slices.Contains(original, late.Key) {
		t.Fatalf("existing revocation or late default changed: %v %v", original, err)
	}
	originalRole, err := f.repo.RoleBySlug(ctx, f.owner.OrgID, "member")
	if err != nil || originalRole.Revision != updated.Revision {
		t.Fatalf("defaults changed role revision: %+v %v", originalRole, err)
	}

}

func TestPermissionSyncConcurrentInstances(t *testing.T) {
	f := newAppFixture(t)
	ctx := t.Context()
	p := permission.App("app.concurrent.read", "Concurrent", "").DefaultFor(permission.AppUser)
	c := extendTestCatalog(t, f.s.config.Catalog, p)
	other := sqlstore.NewDB(testdb.SecondPool(t, f.db.DB), f.db.Driver())
	stores := []*sqlstore.DB{f.db, other}
	var wg sync.WaitGroup
	var applied, upserts atomic.Int32
	results := make(chan error, 2)
	for _, db := range stores {
		wg.Go(func() {
			results <- NewPermissionSyncService(sqlstore.NewUserRepository(db), &countedCatalogStore{PermissionCatalogStore: sqlstore.NewPermissionCatalogRepository(db), applied: &applied, upserts: &upserts}, c).SyncPermissionsOnStartup(ctx)
		})
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if applied.Load() != 1 || upserts.Load() != int32(len(c.Entries())) {
		t.Fatalf("changed catalog applied %d times with %d upserts", applied.Load(), upserts.Load())
	}
	var count int
	if err := f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_role_permissions g JOIN app_permissions p ON p.id=g.permission_id WHERE p.permission_key=$1`, p.Key).Scan(&count); err != nil || count != 1 {
		t.Fatalf("default grant count %d %v", count, err)
	}
}

func TestPermissionSyncRollback(t *testing.T) {
	f := newAppFixture(t)
	c := extendTestCatalog(t, f.s.config.Catalog, permission.App("app.rollback.read", "Rollback", ""))
	broken := &failingCatalogStore{PermissionCatalogStore: sqlstore.NewPermissionCatalogRepository(f.db)}
	if err := NewPermissionSyncService(f.users, broken, c).SyncPermissions(t.Context()); err == nil {
		t.Fatal("partial sync succeeded")
	}
	row, err := f.repo.PermissionByKey(t.Context(), "app.rollback.read")
	if err != nil || row != nil {
		t.Fatalf("partial insert survived rollback: %+v %v", row, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := NewPermissionSyncService(f.users, sqlstore.NewPermissionCatalogRepository(f.db), c).SyncPermissions(ctx); err == nil {
		t.Fatal("canceled sync succeeded")
	}
	p, err := f.repo.PermissionByKey(t.Context(), "app.rollback.read")
	if err != nil || p != nil {
		t.Fatalf("canceled sync wrote data: %+v %v", p, err)
	}
}

type failingCatalogStore struct {
	storage.PermissionCatalogStore
	writes int
}

func (s *failingCatalogStore) UpsertPermission(ctx context.Context, p permissioncatalog.Definition) (string, bool, error) {
	s.writes++
	if s.writes == 2 {
		return "", false, errors.New("injected catalog failure")
	}
	return s.PermissionCatalogStore.UpsertPermission(ctx, p)
}

func TestPermissionProtectedIdentityAndMemberBoundaries(t *testing.T) {
	t.Run("disabled admin identity", func(t *testing.T) {
		f := newAppFixture(t)
		ctx := t.Context()
		root, err := f.repo.RoleBySlug(ctx, "admin")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.ExecContext(ctx, `UPDATE app_roles SET is_enabled=false WHERE id=$1`, root.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := f.s.grantRole(ctx, root.ID, root.Revision); !errors.Is(err, domain.ErrProtectedAppRole) {
			t.Fatalf("disabled protected admin editable: %v", err)
		}
	})
	t.Run("owner and member", func(t *testing.T) {
		f := newOrgPermissionFixture(t)
		ctx := t.Context()
		owner, err := f.repo.RoleBySlug(ctx, f.owner.OrgID, "owner")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.ExecContext(ctx, `UPDATE org_roles SET is_enabled=false WHERE id=$1`, owner.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := f.s.grantRole(ctx, f.owner.OrgID, owner.ID, owner.Revision); !errors.Is(err, domain.ErrProtectedOrgRole) {
			t.Fatalf("disabled owner editable: %v", err)
		}
		if _, err := f.db.ExecContext(ctx, `UPDATE org_roles SET is_enabled=true WHERE id=$1`, owner.ID); err != nil {
			t.Fatal(err)
		}
		member, err := f.repo.RoleBySlug(ctx, f.owner.OrgID, "member")
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"goauth.org.roles.assign", "goauth.org.permissions.read", "goauth.org.organization.delete"} {
			if _, err := f.s.SetRolePermissions(ctx, api.SetOrgRolePermissionsInput{Actor: f.owner, RoleID: member.ID, ExpectedRevision: member.Revision, PermissionKeys: []string{key}}); !errors.Is(err, domain.ErrOrgForbidden) {
				t.Fatalf("member privileged grant %s: %v", key, err)
			}
		}
	})
}

// A matching fingerprint must not enter either lock layer or any write method.
func TestPermissionSyncUnchangedHasNoLocksOrWrites(t *testing.T) {
	f := newAppFixture(t)
	store := &readOnlyCatalogStore{PermissionCatalogStore: sqlstore.NewPermissionCatalogRepository(f.db)}
	if err := NewPermissionSyncService(noCatalogGuard{}, store, f.s.config.Catalog).SyncPermissionsOnStartup(t.Context()); err != nil {
		t.Fatal(err)
	}
}

type noCatalogGuard struct{ storage.AdminGuardStore }

func (noCatalogGuard) WithAdminGuard(context.Context, func(context.Context) error) error {
	return errors.New("unchanged sync acquired account locks")
}

type readOnlyCatalogStore struct{ storage.PermissionCatalogStore }

func (*readOnlyCatalogStore) LockPermissionCatalog(context.Context) error {
	return errors.New("unchanged sync locked catalog")
}
func (*readOnlyCatalogStore) SetCatalogFingerprint(context.Context, string) error {
	return errors.New("unchanged sync wrote fingerprint")
}
func (*readOnlyCatalogStore) UpsertPermission(context.Context, permissioncatalog.Definition) (string, bool, error) {
	return "", false, errors.New("unchanged sync wrote definition")
}
func (*readOnlyCatalogStore) InsertPermissionDefaults(context.Context, permissioncatalog.Definition, string) error {
	return errors.New("unchanged sync wrote defaults")
}

type countedCatalogStore struct {
	storage.PermissionCatalogStore
	applied, upserts *atomic.Int32
}

func (s *countedCatalogStore) SetCatalogFingerprint(ctx context.Context, fingerprint string) error {
	s.applied.Add(1)
	return s.PermissionCatalogStore.SetCatalogFingerprint(ctx, fingerprint)
}
func (s *countedCatalogStore) UpsertPermission(ctx context.Context, p permissioncatalog.Definition) (string, bool, error) {
	s.upserts.Add(1)
	return s.PermissionCatalogStore.UpsertPermission(ctx, p)
}

func TestPermissionSyncWarningsOnUnchangedCatalog(t *testing.T) {
	f := newAppFixture(t)
	ctx := t.Context()
	p := permission.App("app.warnings.read", "Warnings", "")
	c := extendTestCatalog(t, f.s.config.Catalog, p)
	store := sqlstore.NewPermissionCatalogRepository(f.db)
	if err := NewPermissionSyncService(f.users, store, c).SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	c = extendTestCatalog(t, c, p.DefaultFor(permission.AppUser))
	var logged bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logged, nil))
	if err := NewPermissionSyncService(f.users, store, c, logger).SyncPermissionsOnStartup(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged.String(), "WARN") || !strings.Contains(logged.String(), "new roles only") || !strings.Contains(logged.String(), p.Key) {
		t.Fatalf("late-default diagnostic absent: %s", logged.String())
	}
	if _, err := f.db.ExecContext(ctx, `UPDATE app_permissions SET is_enabled=false WHERE permission_key=$1`, p.Key); err != nil {
		t.Fatal(err)
	}
	logged.Reset()
	if err := NewPermissionSyncService(noCatalogGuard{}, &readOnlyCatalogStore{PermissionCatalogStore: store}, c, logger).SyncPermissionsOnStartup(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged.String(), "installed but disabled") || !strings.Contains(logged.String(), p.Key) {
		t.Fatalf("unchanged disabled diagnostic absent: %s", logged.String())
	}
	keys, err := f.repo.RoleGrantKeys(ctx, func() string {
		r, e := f.repo.RoleBySlug(ctx, "user")
		if e != nil {
			t.Fatal(e)
		}
		return r.ID
	}())
	if err != nil || slices.Contains(keys, p.Key) {
		t.Fatalf("late defaults reached existing user role: %v %v", keys, err)
	}
}

func TestPermissionSyncDiagnosticsFailureRollsBack(t *testing.T) {
	f := newAppFixture(t)
	ctx := t.Context()
	p := permission.App("app.failed_diagnostics.read", "Failure", "").DefaultFor(permission.AppUser)
	c := extendTestCatalog(t, f.s.config.Catalog, p)
	before, err := sqlstore.NewPermissionCatalogRepository(f.db).CatalogFingerprint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	broken := &failedCatalogDiagnostics{PermissionCatalogStore: sqlstore.NewPermissionCatalogRepository(f.db)}
	if err := NewPermissionSyncService(f.users, broken, c).SyncPermissions(ctx); err == nil {
		t.Fatal("failed diagnostics succeeded")
	}
	after, err := sqlstore.NewPermissionCatalogRepository(f.db).CatalogFingerprint(ctx)
	if err != nil || before != after {
		t.Fatalf("failed transaction advanced fingerprint: %q %v", after, err)
	}
	if row, err := f.repo.PermissionByKey(ctx, p.Key); err != nil || row != nil {
		t.Fatalf("failed diagnostics committed catalog/defaults: %+v %v", row, err)
	}
}

type failedCatalogDiagnostics struct{ storage.PermissionCatalogStore }

func (*failedCatalogDiagnostics) PermissionCatalogStatus(context.Context) ([]storage.PermissionCatalogStatus, error) {
	return nil, errors.New("injected diagnostics read failure")
}

func TestPermissionSyncConcurrentEmptyInstallation(t *testing.T) {
	raw := testdb.OpenSelected(t)
	testdb.Apply(t, raw)
	first := sqlstore.NewDB(raw, testdb.Driver(raw))
	other := sqlstore.NewDB(testdb.SecondPool(t, raw), testdb.Driver(raw))
	c, err := permissioncatalog.FromConfig(nil, []permission.OrgPermission{permission.Org("org.empty.read", "Empty", "").DefaultFor(permission.OrgMember)})
	if err != nil {
		t.Fatal(err)
	}
	var applied, upserts atomic.Int32
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, db := range []*sqlstore.DB{first, other} {
		wg.Go(func() {
			results <- NewPermissionSyncService(sqlstore.NewUserRepository(db), &countedCatalogStore{PermissionCatalogStore: sqlstore.NewPermissionCatalogRepository(db), applied: &applied, upserts: &upserts}, c).SyncPermissionsOnStartup(t.Context())
		})
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if applied.Load() != 1 || upserts.Load() != int32(len(c.Entries())) {
		t.Fatalf("empty installation applied %d catalogs with %d upserts", applied.Load(), upserts.Load())
	}
	var users int
	if err := raw.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM users`).Scan(&users); err != nil || users != 0 {
		t.Fatalf("sync initialized users: %d %v", users, err)
	}
}

func TestPermissionSyncManualDeletionDoesNotWriteOnUnchangedFingerprint(t *testing.T) {
	f := newAppFixture(t)
	p := permission.App("app.manual.read", "Manual", "")
	c := extendTestCatalog(t, f.s.config.Catalog, p)
	store := sqlstore.NewPermissionCatalogRepository(f.db)
	if err := NewPermissionSyncService(f.users, store, c).SyncPermissions(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ExecContext(t.Context(), `DELETE FROM app_permissions WHERE permission_key=$1`, p.Key); err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logged, nil))
	if err := NewPermissionSyncService(noCatalogGuard{}, &readOnlyCatalogStore{PermissionCatalogStore: store}, c, logger).SyncPermissionsOnStartup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged.String(), "definitions are missing") || !strings.Contains(logged.String(), p.Key) {
		t.Fatalf("missing deletion diagnostic: %s", logged.String())
	}
	if row, err := f.repo.PermissionByKey(t.Context(), p.Key); err != nil || row != nil {
		t.Fatalf("unchanged catalog unexpectedly repaired row: %+v %v", row, err)
	}
	p.Description = "Changed code triggers reconciliation"
	changed := extendTestCatalog(t, c, p)
	if err := NewPermissionSyncService(f.users, store, changed).SyncPermissions(t.Context()); err != nil {
		t.Fatal(err)
	}
	if row, err := f.repo.PermissionByKey(t.Context(), p.Key); err != nil || row == nil {
		t.Fatalf("changed catalog failed to reconcile: %+v %v", row, err)
	}
}

func TestPermissionExplicitSyncRepairsWithMatchingFingerprint(t *testing.T) {
	f := newAppFixture(t)
	ctx := t.Context()
	p := permission.App("app.repair.read", "Repair", "")
	c := extendTestCatalog(t, f.s.config.Catalog, p)
	store := sqlstore.NewPermissionCatalogRepository(f.db)
	syncer := NewPermissionSyncService(f.users, store, c)
	if err := syncer.SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	before, err := store.CatalogFingerprint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ExecContext(ctx, `DELETE FROM app_permissions WHERE permission_key=$1`, p.Key); err != nil {
		t.Fatal(err)
	}
	if err := syncer.SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	row, err := f.repo.PermissionByKey(ctx, p.Key)
	if err != nil || row == nil {
		t.Fatalf("explicit sync skipped missing definition: %+v %v", row, err)
	}
	after, err := store.CatalogFingerprint(ctx)
	if err != nil || before != after {
		t.Fatalf("repair required fingerprint invalidation: %q %v", after, err)
	}
}

func TestPermissionLegacyAdoptionWarnsAndPreservesOperationalState(t *testing.T) {
	f := newAppFixture(t)
	ctx := t.Context()
	p := permission.App("app.legacy.read", "Code-owned name", "Code-owned description").DefaultFor(permission.AppUser)
	id := uuid.NewString()
	if _, err := f.db.ExecContext(ctx, `INSERT INTO app_permissions(id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) VALUES ($1,$2,$3,$4,false,false,7,$5,$6)`, id, p.Key, "Runtime name", "Runtime description", time.Now().UTC(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	role := f.role(t, "legacy-reader")
	if err := f.users.WithAdminGuard(ctx, func(ctx context.Context) error {
		return f.repo.ReplaceRoleGrants(ctx, role.ID, []string{id}, f.admin.UserID, time.Now().UTC())
	}); err != nil {
		t.Fatal(err)
	}
	c := extendTestCatalog(t, f.s.config.Catalog, p)
	var logged bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logged, nil))
	if err := NewPermissionSyncService(f.users, sqlstore.NewPermissionCatalogRepository(f.db), c, logger).SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	row, err := f.repo.PermissionByKey(ctx, p.Key)
	if err != nil || row.ID != id || row.IsEnabled || row.IsSystem || row.Name != p.Name || row.Description != p.Description || row.Revision != 8 {
		t.Fatalf("legacy adoption changed protected state: %+v %v", row, err)
	}
	for _, text := range []string{"installed but disabled", "new roles only", p.Key} {
		if !strings.Contains(logged.String(), text) {
			t.Fatalf("missing adoption diagnostic %q: %s", text, logged.String())
		}
	}
	keys, err := f.repo.RoleGrantKeys(ctx, role.ID)
	if err != nil || !slices.Contains(keys, p.Key) {
		t.Fatalf("legacy grants lost: %v %v", keys, err)
	}
	baseline, err := f.repo.RoleBySlug(ctx, "user")
	if err != nil {
		t.Fatal(err)
	}
	defaults, err := f.repo.RoleGrantKeys(ctx, baseline.ID)
	if err != nil || slices.Contains(defaults, p.Key) {
		t.Fatalf("adoption applied defaults retroactively: %v %v", defaults, err)
	}
	f.s.config.Catalog, f.s.config.Logger = c, logger
	f.allowed(t, f.admin, p.Key, false)
}
