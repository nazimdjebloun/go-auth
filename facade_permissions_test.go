package goauth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/permission"
)

type permissionGuardBuilder struct {
	name    string
	scope   permission.Scope
	builtin string
	path    string
	build   func(*Auth, string) http.Handler
}

func permissionGuardBuilders() []permissionGuardBuilder {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	scoped := func(w http.ResponseWriter, _ *http.Request, _ OrgScope) { w.WriteHeader(http.StatusNoContent) }
	return []permissionGuardBuilder{
		{
			name: "app", scope: permission.AppScope, builtin: "goauth.app.users.read",
			build: func(a *Auth, key string) http.Handler {
				return a.RequireAppPermission(permission.App(key, "", ""))(next)
			},
		},
		{
			name: "org", scope: permission.OrgScope, builtin: "goauth.org.members.read",
			build: func(a *Auth, key string) http.Handler {
				return a.RequireOrgPermission(permission.Org(key, "", ""))(next)
			},
		},
		{
			name: "active org", scope: permission.OrgScope, builtin: "goauth.org.members.read",
			build: func(a *Auth, key string) http.Handler {
				return a.RequireActiveOrgPermission(permission.Org(key, "", ""))(next)
			},
		},
		{
			name: "org scope", scope: permission.OrgScope, builtin: "goauth.org.members.read",
			build: func(a *Auth, key string) http.Handler {
				return a.RequireOrgPermissionScope(permission.Org(key, "", ""), scoped)
			},
		},
		{
			name: "active org scope", scope: permission.OrgScope, builtin: "goauth.org.members.read",
			build: func(a *Auth, key string) http.Handler {
				return a.RequireActiveOrgPermissionScope(permission.Org(key, "", ""), scoped)
			},
		},
		{
			name: "protected org scope", scope: permission.OrgScope, builtin: "goauth.org.members.read",
			build: func(a *Auth, key string) http.Handler {
				return a.ProtectOrgScope("GET /orgs/{orgID}/exports", permission.Org(key, "", ""), scoped)
			},
		},
		{
			name: "protected active org scope", scope: permission.OrgScope,
			builtin: "goauth.org.members.read", path: "/exports",
			build: func(a *Auth, key string) http.Handler {
				return a.ProtectActiveOrgScope("GET /exports", permission.Org(key, "", ""), scoped)
			},
		},
	}
}

func TestPermissionGuardSetupRejectsUndeclaredKeys(t *testing.T) {
	f := newAppHTTPFixture(t, false, false,
		WithOrganizations(OrganizationConfig{Enable: true}),
		WithOrgPermissions(OrgPermissionsConfig{Enable: true}),
	)
	for _, guard := range permissionGuardBuilders() {
		t.Run(guard.name, func(t *testing.T) {
			wrongScope := "org.projects.read"
			wrongReserved := "goauth.org.members.read"
			if guard.scope == permission.OrgScope {
				wrongScope = "app.posts.read"
				wrongReserved = "goauth.app.users.read"
			}
			for _, test := range []struct{ name, key string }{
				{name: "zero value", key: ""},
				{name: "typo", key: "projects.raed"},
				{name: "malformed", key: "projects..read"},
				{name: "wildcard", key: "projects.*"},
				{name: "too long", key: "projects." + strings.Repeat("a", 160)},
				{name: "other scope only", key: wrongScope},
				{name: "other reserved scope", key: wrongReserved},
				{name: "unknown reserved", key: "goauth." + string(guard.scope) + ".unknown.read"},
			} {
				t.Run(test.name, func(t *testing.T) {
					defer func() {
						failure := recover()
						if failure == nil {
							t.Fatal("undeclared guard survived setup")
						}
						message := fmt.Sprint(failure)
						if !strings.Contains(message, string(guard.scope)+" permission") ||
							!strings.Contains(message, fmt.Sprintf("%q", test.key)) ||
							!strings.Contains(message, "catalog") {
							t.Fatalf("unhelpful setup failure: %s", message)
						}
					}()
					guard.build(f.a, test.key)
				})
			}
		})
	}
}

func TestPermissionGuardFactoriesValidateBeforeWrapping(t *testing.T) {
	f := newAppHTTPFixture(t, false, false,
		WithOrganizations(OrganizationConfig{Enable: true}),
		WithOrgPermissions(OrgPermissionsConfig{Enable: true}),
	)
	for _, test := range []struct {
		name    string
		factory func() func(http.Handler) http.Handler
	}{
		{name: "app", factory: func() func(http.Handler) http.Handler {
			return f.a.RequireAppPermission(permission.AppPermission{})
		}},
		{name: "org", factory: func() func(http.Handler) http.Handler {
			return f.a.RequireOrgPermission(permission.OrgPermission{})
		}},
		{name: "active org", factory: func() func(http.Handler) http.Handler {
			return f.a.RequireActiveOrgPermission(permission.OrgPermission{})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("invalid factory returned before validation")
				}
			}()
			_ = test.factory()
		})
	}
}

func TestPermissionGuardSetupUsesScopedCatalogWithoutSQL(t *testing.T) {
	const key = "exports.read"
	f := newAppHTTPFixture(t, false, false,
		WithAppPermissions(AppPermissionsConfig{Enable: true, Permissions: []permission.AppPermission{
			permission.App(key, "App exports", ""),
		}}),
		WithOrganizations(OrganizationConfig{Enable: true}),
		WithOrgPermissions(OrgPermissionsConfig{Enable: true, Permissions: []permission.OrgPermission{
			permission.Org(key, "Org exports", ""),
		}}),
	)
	// There are no organizations or business grants. Definition rows need not
	// exist or be enabled to construct a guard for a declared identity.
	if _, err := f.db.ExecContext(t.Context(), "DELETE FROM app_permissions WHERE permission_key=$1", key); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ExecContext(
		t.Context(), "UPDATE org_permissions SET is_enabled=false WHERE permission_key=$1", key,
	); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, guard := range permissionGuardBuilders() {
		t.Run(guard.name, func(t *testing.T) {
			// Metadata is deliberately empty: guard identity is only scope/key.
			if guard.build(f.a, key) == nil || guard.build(f.a, guard.builtin) == nil {
				t.Fatal("declared guard was not constructed")
			}
		})
	}
}

func TestPermissionGuardSetupPreservesUnavailableHTTP(t *testing.T) {
	f := newAppHTTPFixture(t, false, false)
	cfg := f.a.cfg.clone()
	WithAppPermissions(AppPermissionsConfig{})(&cfg)
	disabled, err := New(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(disabled.Close)
	for _, test := range []struct {
		name string
		auth *Auth
		code string
	}{
		{name: "disabled capabilities", auth: disabled, code: "permissions_disabled"},
		{name: "service transport", auth: &Auth{cfg: Config{transport: TransportServices}}, code: "http_disabled"},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, guard := range permissionGuardBuilders() {
				t.Run(guard.name, func(t *testing.T) {
					// Unknown keys retain the existing unavailable-capability response.
					response := httptest.NewRecorder()
					path := guard.path
					if path == "" {
						path = "/orgs/example/exports"
					}
					request := httptest.NewRequest("GET", path, nil)
					request.AddCookie(&http.Cookie{
						Name: f.a.cookies.Name, Value: f.token,
						Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
					})
					guard.build(test.auth, "unknown.permission").ServeHTTP(response, request)
					if response.Code != http.StatusServiceUnavailable ||
						!strings.Contains(response.Body.String(), test.code) {
						t.Fatalf("unavailable guard: %d %s", response.Code, response.Body.String())
					}
				})
			}
		})
	}
}

func TestPermissionGuardSetupKeepsInstanceCatalog(t *testing.T) {
	const oldKey, newKey = "exports.original", "exports.replacement"
	f := newAppHTTPFixture(t, false, false,
		WithAppPermissions(AppPermissionsConfig{Enable: true, Permissions: []permission.AppPermission{
			permission.App(oldKey, "Original", ""),
		}}),
		WithOrganizations(OrganizationConfig{Enable: true}),
		WithOrgPermissions(OrgPermissionsConfig{Enable: true, Permissions: []permission.OrgPermission{
			permission.Org(oldKey, "Original", ""),
		}}),
	)
	cfg := f.a.cfg.clone()
	first, err := New(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Close)
	WithAppPermissions(AppPermissionsConfig{Enable: true, Permissions: []permission.AppPermission{
		permission.App(newKey, "Replacement", ""),
	}})(&cfg)
	WithOrgPermissions(OrgPermissionsConfig{Enable: true, Permissions: []permission.OrgPermission{
		permission.Org(newKey, "Replacement", ""),
	}})(&cfg)
	second, err := New(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(second.Close)
	for _, guard := range permissionGuardBuilders() {
		for _, instance := range []struct {
			name, known, unknown string
			auth                 *Auth
		}{
			{name: "first", known: oldKey, unknown: newKey, auth: first},
			{name: "second", known: newKey, unknown: oldKey, auth: second},
		} {
			t.Run(guard.name+"/"+instance.name, func(t *testing.T) {
				guard.build(instance.auth, instance.known)
				defer func() {
					if failure := recover(); failure == nil {
						t.Fatal("instance accepted another config's permission")
					}
				}()
				guard.build(instance.auth, instance.unknown)
			})
		}
	}
}

func TestPermissionGuardSetupDoesNotAuthorizeMissingDefinitions(t *testing.T) {
	f := newOrgPermissionsRegressionFixture(t)
	if err := f.a.Trusted().Org.SetActiveOrg(t.Context(), api.SetActiveOrgInput{
		UserID: f.admin.UserID, SessionID: f.admin.SessionID, OrgID: f.actor.OrgID,
	}); err != nil {
		t.Fatal(err)
	}
	for _, guard := range permissionGuardBuilders() {
		t.Run(guard.name, func(t *testing.T) {
			key, table := "app.posts.read", "app_permissions"
			if guard.scope == permission.OrgScope {
				key, table = "org.tasks.read", "org_permissions"
			}
			// Reconcile between cases, so each guard sees an enabled row before
			// constructing the handler. No grants reference these business keys.
			if err := f.a.SyncPermissions(t.Context()); err != nil {
				t.Fatal(err)
			}
			handler := f.a.RequireAuth(guard.build(f.a, key))
			request := func(want int) {
				t.Helper()
				path := guard.path
				if path == "" {
					path = "/orgs/" + f.actor.OrgID + "/exports"
				}
				r := httptest.NewRequest("GET", path, nil)
				r.SetPathValue("orgID", f.actor.OrgID)
				r.AddCookie(&http.Cookie{
					Name: f.a.cookies.Name, Value: f.token,
					Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
				})
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				if w.Code != want {
					t.Fatalf("permission request: %d %s, want %d", w.Code, w.Body.String(), want)
				}
			}
			request(http.StatusNoContent)
			if _, err := f.db.ExecContext(t.Context(), "DELETE FROM "+table+" WHERE permission_key=$1", key); err != nil {
				t.Fatal(err)
			}
			// Even platform administrator/owner requests must reload the row.
			request(http.StatusForbidden)
		})
	}
}
