package goauth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/nazimdjebloun/go-auth/internal/testdb"
	"github.com/nazimdjebloun/go-auth/permission"
)

func TestPermissionValidationBeforeDatabase(t *testing.T) {
	// An unreachable DB must never hide declaration errors: New and
	// SyncPermissions validate the config they are given before any query.
	cfg, err := NewConfig(minimalOpts()...)
	if err != nil {
		t.Fatal(err)
	}
	changeAfterValidation(cfg, WithAppPermissions(AppPermissionsConfig{Permissions: []permission.AppPermission{permission.App("goauth.app.invalid.action", "Reserved", "")}}))
	a, err := New(t.Context(), cfg)
	if err == nil || a != nil {
		if a != nil {
			closeAuth(t, a)
		}
		t.Fatal("invalid declarations accepted")
	}
	if err := SyncPermissions(t.Context(), cfg); err == nil {
		t.Fatal("standalone sync accepted invalid declarations")
	}
}

func TestPermissionSyncBeforeConstruction(t *testing.T) {
	raw := testdb.OpenSelected(t)
	dialect := testdb.Driver(raw)
	if _, err := Migrate(t.Context(), raw, MigrationOptions{Driver: dialect}); err != nil {
		t.Fatal(err)
	}
	p := permission.App("app.provisioned.view", "Provisioned", "Before construction").DefaultFor(permission.AppUser)
	driver := Driver(dialect)
	if dialect == "sqlite" {
		driver = DriverSQLite
	}
	cfg, err := NewConfig(minimalOpts(
		WithApp(AppConfig{Name: "Provisioner", BaseURL: "https://example.com", Database: DatabaseConfig{Driver: driver, DB: raw}}),
		WithAppPermissions(AppPermissionsConfig{Enabled: true, EnabledManagementHTTP: true, Permissions: []permission.AppPermission{p}}),
	)...)
	if err != nil {
		t.Fatal(err)
	}
	if err := SyncPermissions(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	repo := sqlstore.NewAppPermissionsRepository(sqlstore.NewDB(raw, dialect))
	definition, err := repo.PermissionByKey(t.Context(), p.Key)
	if err != nil || definition == nil {
		t.Fatalf("standalone sync did not insert definition: %+v %v", definition, err)
	}
	var roles, defaults int
	if err := raw.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM app_roles`).Scan(&roles); err != nil || roles != 0 {
		t.Fatalf("standalone sync initialized identities: %d %v", roles, err)
	}
	if err := raw.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM app_permission_defaults`).Scan(&defaults); err != nil || defaults != 1 {
		t.Fatalf("insertion defaults not stored: %d %v", defaults, err)
	}
	a, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	closeAuth(t, a)
	if err := raw.PingContext(t.Context()); err != nil {
		t.Fatalf("borrowed DB was closed: %v", err)
	}
	after, err := repo.PermissionByKey(t.Context(), p.Key)
	if err != nil || after == nil || after.ID != definition.ID || after.Revision != definition.Revision {
		t.Fatalf("constructor changed provisioned definition: %+v %v", after, err)
	}
}

func TestPermissionWriterRoutesRemoved(t *testing.T) {
	f := newAppHTTPFixture(t, true, false)
	for _, method := range []string{"POST", "PATCH", "DELETE"} {
		path := "/admin/authorization/permissions"
		want := 405
		if method != "POST" {
			path += "/11111111-1111-4111-8111-111111111111"
			want = 404
		}
		f.request(t, method, path, `{"key":"app.projects.read","name":"Forbidden writer"}`, f.token, want)
	}
	f.request(t, "PATCH", "/admin/authorization/library-permissions", `{"create":["goauth.app.users.read"]}`, f.token, 405)
}

func TestPermissionDefaultUserRevocationSurvivesRestart(t *testing.T) {
	p := permission.App("app.baseline.view", "View baseline", "").DefaultFor(permission.AppUser)
	f := newAppHTTPFixture(t, true, false, WithAppPermissions(AppPermissionsConfig{Enabled: true, EnabledManagementHTTP: true, Permissions: []permission.AppPermission{p}}))
	ctx := t.Context()
	account, err := f.a.Register(ctx, api.RegisterInput{Email: "baseline@example.test", Name: "Baseline", Password: "Test-Password-123!"})
	if err != nil {
		t.Fatal(err)
	}
	input := api.CheckAppPermissionInput{Actor: api.AppPermissionActor{UserID: account.User.ID, SessionID: account.Session.ID}, Permission: p}
	decision, err := f.a.Services().AppPermissions.CheckPermission(ctx, input)
	if err != nil || !decision.Allowed {
		t.Fatalf("creation defaults absent: %+v %v", decision, err)
	}
	repo := sqlstore.NewAppPermissionsRepository(f.db)
	baseline, err := repo.RoleBySlug(ctx, "user")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.a.Services().AppPermissions.SetRolePermissions(ctx, api.SetAppRolePermissionsInput{Actor: f.admin, RoleID: baseline.ID, ExpectedRevision: baseline.Revision, PermissionKeys: []string{"goauth.app.roles.read"}}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("baseline role administration allowed: %v", err)
	}
	updated, err := f.a.Services().AppPermissions.SetRolePermissions(ctx, api.SetAppRolePermissionsInput{Actor: f.admin, RoleID: baseline.ID, ExpectedRevision: baseline.Revision, PermissionKeys: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.a.SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(t.Context(), &f.a.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAuth(t, restarted)
	decision, err = restarted.Services().AppPermissions.CheckPermission(ctx, input)
	if err != nil || decision.Allowed {
		t.Fatalf("restart restored revoked default: %+v %v", decision, err)
	}
	after, err := repo.RoleBySlug(ctx, "user")
	if err != nil || after.Revision != updated.Revision {
		t.Fatalf("startup changed revision: %+v %v", after, err)
	}
}

// New takes its startup deadline from its context. Only a context without a
// deadline gets the default, and only that default's expiry carries the
// pre-provisioning hint; a caller's own deadline is theirs to explain.
func TestStartupDeadlineComesFromTheContext(t *testing.T) {
	raw := testdb.OpenSelected(t)
	dialect := testdb.Driver(raw)
	driver := Driver(dialect)
	if dialect == "sqlite" {
		driver = DriverSQLite
	}
	if _, err := Migrate(t.Context(), raw, MigrationOptions{Driver: dialect}); err != nil {
		t.Fatal(err)
	}
	config := func(t *testing.T) *Config {
		t.Helper()
		cfg, err := NewConfig(minimalOpts(WithApp(AppConfig{Name: "Timeout", BaseURL: "https://example.com", Database: DatabaseConfig{Driver: driver, DB: raw}}))...)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.startupTimeout != defaultStartupTimeout {
			t.Fatalf("default startup deadline = %s, want %s", cfg.startupTimeout, defaultStartupTimeout)
		}
		cfg.startupTimeout = time.Nanosecond // make the default expire at once
		return cfg
	}

	t.Run("default deadline expires with a hint", func(t *testing.T) {
		a, err := New(context.Background(), config(t))
		if a != nil {
			closeAuth(t, a)
			t.Fatal("expired startup succeeded")
		}
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "goauth.SyncPermissions(ctx, cfg)") {
			t.Fatalf("default deadline error lacks the provisioning hint: %v", err)
		}
	})
	t.Run("a caller deadline replaces the default", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		a, err := New(ctx, config(t))
		if err != nil {
			t.Fatalf("startup with a one-minute caller deadline: %v", err)
		}
		closeAuth(t, a)
	})
}

func TestPermissionExplicitPublicSyncRepairsMissingDefinitions(t *testing.T) {
	app := permission.App("app.repair.view", "Repair app", "")
	org := permission.Org("org.repair.view", "Repair org", "")
	once := permission.App("app.repair.once", "Once-only default", "").DefaultFor(permission.AppUser)
	f := newAppHTTPFixture(t, true, false,
		WithAppPermissions(AppPermissionsConfig{Enabled: true, EnabledManagementHTTP: true, Permissions: []permission.AppPermission{app, once}}),
		WithOrganizations(OrganizationConfig{Enabled: true}),
		WithOrgPermissions(OrgPermissionsConfig{Enabled: true, Permissions: []permission.OrgPermission{org}}),
	)
	ctx := t.Context()
	repo := sqlstore.NewAppPermissionsRepository(f.db)
	baseline, err := repo.RoleBySlug(ctx, "user")
	if err != nil {
		t.Fatal(err)
	}
	updated, err := f.a.Services().AppPermissions.SetRolePermissions(ctx, api.SetAppRolePermissionsInput{Actor: f.admin, RoleID: baseline.ID, ExpectedRevision: baseline.Revision, PermissionKeys: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"package function", "Auth method"} {
		t.Run(method, func(t *testing.T) {
			for table, key := range map[string]string{"app_permissions": app.Key, "org_permissions": org.Key} {
				if _, err := f.db.ExecContext(ctx, `DELETE FROM `+table+` WHERE permission_key=$1`, key); err != nil {
					t.Fatal(err)
				}
			}
			if method == "package function" {
				err = SyncPermissions(ctx, &f.a.cfg)
			} else {
				err = f.a.SyncPermissions(ctx)
			}
			if err != nil {
				t.Fatal(err)
			}
			for table, key := range map[string]string{"app_permissions": app.Key, "org_permissions": org.Key} {
				var count int
				if err := f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE permission_key=$1`, key).Scan(&count); err != nil || count != 1 {
					t.Fatalf("explicit reconciliation left %s missing: %d %v", table, count, err)
				}
			}
			keys, err := repo.RoleGrantKeys(ctx, baseline.ID)
			if err != nil || len(keys) != 0 {
				t.Fatalf("repair restored revoked defaults: %v %v", keys, err)
			}
			role, err := repo.RoleBySlug(ctx, "user")
			if err != nil || role.Revision != updated.Revision {
				t.Fatalf("repair changed role revision: %+v %v", role, err)
			}
		})
	}
}
