package permissioncatalog

import (
	"testing"

	"github.com/nazimdjebloun/go-auth/permission"
)

func TestCatalogValidation(t *testing.T) {
	valid := app("app.projects.read", "Read projects", "")
	for _, test := range []struct {
		name    string
		entries []Definition
	}{
		{"duplicate", []Definition{valid, valid}},
		{"reserved app", []Definition{app("goauth.app.users.read", "Read", "")}},
		{"reserved org", []Definition{org("goauth.org.members.read", "Read", "")}},
		{"wrong scope", []Definition{{Scope: "invalid", Key: "app.projects.read", Name: "Read"}}},
		{"bad key", []Definition{app("app.Bad.read", "Read", "")}},
		{"empty name", []Definition{app("app.projects.read", "", "")}},
		{"unknown role", []Definition{valid.DefaultFor("app:unknown")}},
		{"cross scope role", []Definition{valid.DefaultFor(RoleOrgMember)}},
		{"privileged member default", []Definition{org("org.projects.read", "Read", "").DefaultFor(RoleAppUser)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := New(test.entries); err == nil {
				t.Fatal("invalid catalog accepted")
			}
		})
	}
	c, err := New([]Definition{valid.DefaultFor(RoleAppUser)})
	if err != nil {
		t.Fatal(err)
	}
	entries := c.Entries()
	for i := range entries {
		entries[i].Key = "changed"
		if len(entries[i].DefaultRoles) > 0 {
			entries[i].DefaultRoles[0] = "changed"
		}
	}
	if p, ok := c.Lookup(permission.ScopeApp, valid.Key); !ok || p.DefaultRoles[0] != RoleAppUser {
		t.Fatal("catalog aliased caller memory")
	}
}

func TestBaselineRoleBoundaries(t *testing.T) {
	for _, key := range []string{"goauth.org.roles.assign", "goauth.org.permissions.read", "goauth.org.organization.delete"} {
		if DefaultRoleAllowed(org(key, "Read", ""), RoleOrgMember) {
			t.Fatalf("member may receive %s", key)
		}
	}
	for _, key := range []string{"goauth.app.roles.assign", "goauth.app.permissions.read"} {
		if DefaultRoleAllowed(app(key, "Read", ""), RoleAppUser) {
			t.Fatalf("user may receive %s", key)
		}
	}
}

func TestCatalogFingerprintTracksDeclarations(t *testing.T) {
	p := org("projects.read", "Read", "").DefaultFor(RoleOrgAdmin, RoleOrgMember)
	a, err := New([]Definition{p})
	if err != nil {
		t.Fatal(err)
	}
	reordered, err := New([]Definition{p.DefaultFor(RoleOrgMember, RoleOrgAdmin)})
	if err != nil {
		t.Fatal(err)
	}
	if a.Fingerprint() != reordered.Fingerprint() {
		t.Fatal("role order changed fingerprint")
	}
	for _, test := range []struct {
		name        string
		declaration Definition
	}{
		{"metadata", org(p.Key, "Renamed", "").DefaultFor(RoleOrgAdmin, RoleOrgMember)},
		{"add default", p.DefaultFor()},
		{"key", org("projects.view", "Read", "").DefaultFor(RoleOrgAdmin, RoleOrgMember)},
		{"scope", app(p.Key, "Read", "")},
	} {
		t.Run(test.name, func(t *testing.T) {
			b, err := New([]Definition{test.declaration})
			if err != nil {
				t.Fatal(err)
			}
			if a.Fingerprint() == b.Fingerprint() {
				t.Fatal("changed declaration kept fingerprint")
			}
		})
	}
}

func TestCatalogFingerprintTracksLibraryVersionAndBuiltins(t *testing.T) {
	current := Default()
	old := Default()
	old.libraryVersion = "v0.5.0"
	if current.Fingerprint() == old.Fingerprint() {
		t.Fatal("library version omitted")
	}
	for _, mutate := range []func(*Definition){
		func(p *Definition) { p.Name += " updated" },
		func(p *Definition) { p.Description += " updated" },
		func(p *Definition) { p.DefaultRoles = nil },
	} {
		changed := Default()
		for i := range changed.entries {
			if changed.entries[i].Key == "goauth.org.organization.read" {
				mutate(&changed.entries[i])
				break
			}
		}
		if current.Fingerprint() == changed.Fingerprint() {
			t.Fatal("merged builtin metadata/defaults omitted")
		}
	}
	missing := Default()
	missing.entries = missing.entries[1:]
	if current.Fingerprint() == missing.Fingerprint() {
		t.Fatal("builtin addition omitted")
	}
}

func TestBaselineAllowListRejectsFutureLibraryKeys(t *testing.T) {
	for _, key := range []string{"goauth.app.future.read", "goauth.org.future.read", "goauth.future.read"} {
		if DefaultRoleAllowed(app(key, "Future", ""), RoleAppUser) || DefaultRoleAllowed(org(key, "Future", ""), RoleOrgMember) {
			t.Fatalf("new library key silently grantable: %s", key)
		}
	}
	if !DefaultRoleAllowed(app("billing.invoices.read", "Read", ""), RoleAppUser) || !DefaultRoleAllowed(org("billing.invoices.read", "Read", ""), RoleOrgMember) {
		t.Fatal("business key rejected")
	}
}
