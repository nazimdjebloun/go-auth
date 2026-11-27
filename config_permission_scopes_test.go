package goauth

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/permission"
)

func TestPermissionScopePlacementIsCompileTimeError(t *testing.T) {
	command := exec.CommandContext(t.Context(), "go", "test", "-run", "^$", "./testdata/permission_scope")
	output, err := command.CombinedOutput()
	if err == nil {
		t.Fatal("wrong-scope config literals compiled")
	}
	for _, expected := range []string{
		"cannot use permission.Org(", "as permission.AppPermission", "cannot use permission.App(", "as permission.OrgPermission",
		"cannot use permission.OrgMember", "as permission.AppDefaultRole", "cannot use permission.AppUser", "as permission.OrgDefaultRole",
	} {
		if !strings.Contains(string(output), expected) {
			t.Fatalf("missing expected type error %q: %s", expected, output)
		}
	}
}

func TestPermissionScopedConfigValidation(t *testing.T) {
	for _, test := range []struct {
		name, path string
		options    []Option
	}{
		{"app duplicate", "AppPermissions.Permissions", []Option{WithAppPermissions(AppPermissionsConfig{Permissions: []permission.AppPermission{permission.App("projects.read", "Read", ""), permission.App("projects.read", "Duplicate", "")}})}},
		{"org duplicate", "OrgPermissions.Permissions", []Option{WithOrgPermissions(OrgPermissionsConfig{Permissions: []permission.OrgPermission{permission.Org("projects.read", "Read", ""), permission.Org("projects.read", "Duplicate", "")}})}},
		{"app reserved", "AppPermissions.Permissions", []Option{WithAppPermissions(AppPermissionsConfig{Permissions: []permission.AppPermission{permission.App("goauth.app.users.read", "Reserved", "")}})}},
		{"org reserved", "OrgPermissions.Permissions", []Option{WithOrgPermissions(OrgPermissionsConfig{Permissions: []permission.OrgPermission{permission.Org("goauth.org.members.read", "Reserved", "")}})}},
		{"app key format", "AppPermissions.Permissions", []Option{WithAppPermissions(AppPermissionsConfig{Permissions: []permission.AppPermission{permission.App("Bad.key", "Bad", "")}})}},
		{"org key format", "OrgPermissions.Permissions", []Option{WithOrgPermissions(OrgPermissionsConfig{Permissions: []permission.OrgPermission{permission.Org("Bad.key", "Bad", "")}})}},
		{"app unknown default", "AppPermissions.Permissions", []Option{WithAppPermissions(AppPermissionsConfig{Permissions: []permission.AppPermission{permission.App("projects.read", "Read", "").DefaultFor("app:unknown")}})}},
		{"org unknown default", "OrgPermissions.Permissions", []Option{WithOrgPermissions(OrgPermissionsConfig{Permissions: []permission.OrgPermission{permission.Org("projects.read", "Read", "").DefaultFor("org:unknown")}})}},
		{"app cross-scope default", "AppPermissions.Permissions", []Option{WithAppPermissions(AppPermissionsConfig{Permissions: []permission.AppPermission{permission.App("projects.read", "Read", "").DefaultFor("org:member")}})}},
		{"org cross-scope default", "OrgPermissions.Permissions", []Option{WithOrgPermissions(OrgPermissionsConfig{Permissions: []permission.OrgPermission{permission.Org("projects.read", "Read", "").DefaultFor("app:user")}})}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewConfig(minimalOpts(test.options...)...)
			if err == nil || !strings.Contains(err.Error(), test.path) {
				t.Fatalf("expected per-scope validation at %s, got %v", test.path, err)
			}
		})
	}
	// The same exact key in separate scopes is a separate identity.
	cfg, err := NewConfig(minimalOpts(WithAppPermissions(AppPermissionsConfig{Permissions: []permission.AppPermission{permission.App("app.projects.read", "App", "")}}), WithOrgPermissions(OrgPermissionsConfig{Permissions: []permission.OrgPermission{permission.Org("app.projects.read", "Org", "")}}))...)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := permissioncatalog.FromConfig(cfg.appPermissions.Permissions, cfg.orgPermissions.Permissions)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := catalog.Lookup(permission.ScopeApp, "app.projects.read"); !ok {
		t.Fatal("app declaration absent")
	}
	if _, ok := catalog.Lookup(permission.ScopeOrg, "app.projects.read"); !ok {
		t.Fatal("org declaration absent")
	}
}

func TestPermissionScopedConfigCloneAndDescribe(t *testing.T) {
	app := AppPermissionsConfig{Enable: true, Permissions: []permission.AppPermission{permission.App("projects.read", "App", "App description").DefaultFor(permission.AppUser)}}
	org := OrgPermissionsConfig{Enable: true, Permissions: []permission.OrgPermission{permission.Org("projects.read", "Org", "Org description").DefaultFor(permission.OrgAdmin, permission.OrgMember)}}
	cfg, err := NewConfig(minimalOpts(WithAppPermissions(app), WithOrgPermissions(org), WithOrganizations(OrganizationConfig{Enable: true}))...)
	if err != nil {
		t.Fatal(err)
	}
	app.Permissions[0].Name = "caller mutation"
	app.Permissions[0].DefaultRoles[0] = "invalid"
	org.Permissions[0].Name = "caller mutation"
	org.Permissions[0].DefaultRoles[0] = "invalid"
	cloned := cfg.clone()
	cloned.appPermissions.Permissions[0].Name = "clone mutation"
	cloned.appPermissions.Permissions[0].DefaultRoles[0] = "invalid"
	cloned.orgPermissions.Permissions[0].Name = "clone mutation"
	cloned.orgPermissions.Permissions[0].DefaultRoles[0] = "invalid"
	description, err := cfg.Describe()
	if err != nil {
		t.Fatal(err)
	}
	if len(description.AppPermissions.Permissions) != 1 || len(description.OrgPermissions.Permissions) != 1 {
		t.Fatalf("describe included internal built-ins or lost declarations: %+v %+v", description.AppPermissions, description.OrgPermissions)
	}
	if description.AppPermissions.Permissions[0].Name != "App" || description.OrgPermissions.Permissions[0].Name != "Org" {
		t.Fatal("config aliased caller or clone")
	}
	description.AppPermissions.Permissions[0].DefaultFor[0] = "invalid"
	description.OrgPermissions.Permissions[0].DefaultFor[0] = "invalid"
	if cfg.appPermissions.Permissions[0].DefaultRoles[0] != permission.AppUser || cfg.orgPermissions.Permissions[0].DefaultRoles[0] != permission.OrgAdmin {
		t.Fatal("description aliased config defaults")
	}
	if !description.AppPermissions.Enabled || !description.OrgPermissions.Enabled || description.StartupTimeout != "10s" {
		t.Fatal("describe omitted effective policy")
	}
	// Existing whole-section replacement semantics apply to declarations too.
	WithAppPermissions(AppPermissionsConfig{Enable: true})(cfg)
	if len(cfg.appPermissions.Permissions) != 0 || len(cfg.orgPermissions.Permissions) != 1 {
		t.Fatal("scope config replacement crossed boundaries or retained old declarations")
	}
}

func TestPermissionLargeFeatureCatalog(t *testing.T) {
	projects := []permission.AppPermission{
		permission.App("projects.read", "Read projects", "").DefaultFor(permission.AppUser),
		permission.App("projects.create", "Create projects", "").DefaultFor(permission.AppUser),
		permission.App("projects.delete", "Delete projects", ""),
	}
	billing := []permission.AppPermission{permission.App("billing.invoices.read", "Read invoices", ""), permission.App("billing.invoices.pay", "Pay invoices", "")}
	all := append(projects, billing...)
	all = append(all, permission.App("reports.export", "Export reports", ""))
	cfg, err := NewConfig(minimalOpts(
		WithAppPermissions(AppPermissionsConfig{Enable: true, DefaultRoleSlug: "user", Permissions: all}),
		WithOrganizations(OrganizationConfig{Enable: true}),
		WithOrgPermissions(OrgPermissionsConfig{Enable: true, Permissions: []permission.OrgPermission{
			permission.Org("projects.read", "Read projects", "").DefaultFor(permission.OrgAdmin, permission.OrgMember),
			permission.Org("projects.update", "Edit projects", "").DefaultFor(permission.OrgAdmin),
			permission.Org("projects.export", "Export projects", ""),
		}}),
	)...)
	if err != nil {
		t.Fatal(err)
	}
	c, err := permissioncatalog.FromConfig(cfg.appPermissions.Permissions, cfg.orgPermissions.Permissions)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.DefaultKeys(permissioncatalog.RoleAppUser), ","); got != "projects.create,projects.read" {
		t.Fatalf("app defaults: %s", got)
	}
	if _, ok := c.Lookup(permission.ScopeOrg, "projects.read"); !ok {
		t.Fatal("org catalog missing")
	}
}
