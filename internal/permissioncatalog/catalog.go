// Package permissioncatalog validates and freezes the running binary's catalog.
package permissioncatalog

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/nazimdjebloun/go-auth/internal/release"
	"github.com/nazimdjebloun/go-auth/permission"
)

var keyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)

// Role is a built-in role identity as stored in SQL and the catalog
// fingerprint: "app:user", "org:admin" or "org:member". The public
// permission.AppDefaultRole and permission.OrgDefaultRole values convert to it.
type Role string

// The built-in roles a definition can name as defaults.
const (
	RoleAppUser   = Role(permission.AppUser)
	RoleOrgAdmin  = Role(permission.OrgAdmin)
	RoleOrgMember = Role(permission.OrgMember)
)

// Definition is the internal, scope-bearing catalog/storage record.
// Public configuration and check helpers accept only the two scoped types.
type Definition struct {
	Scope                  permission.Scope
	Key, Name, Description string
	DefaultRoles           []Role
}

// DefaultFor returns a copy of p that grants itself to roles when they are
// created.
func (p Definition) DefaultFor(roles ...Role) Definition {
	p.DefaultRoles = append([]Role(nil), roles...)
	return p
}

// FromApp converts a public app permission declaration to a catalog definition.
func FromApp(p permission.AppPermission) Definition {
	return Definition{Scope: permission.ScopeApp, Key: p.Key, Name: p.Name, Description: p.Description, DefaultRoles: roles(p.DefaultRoles)}
}

// FromOrg converts a public org permission declaration to a catalog definition.
func FromOrg(p permission.OrgPermission) Definition {
	return Definition{Scope: permission.ScopeOrg, Key: p.Key, Name: p.Name, Description: p.Description, DefaultRoles: roles(p.DefaultRoles)}
}
func roles[R permission.AppDefaultRole | permission.OrgDefaultRole](in []R) []Role {
	if in == nil {
		return nil
	}
	out := make([]Role, len(in))
	for i, role := range in {
		out[i] = Role(role)
	}
	return out
}
func app(key, name, description string) Definition {
	return FromApp(permission.App(key, name, description))
}
func org(key, name, description string) Definition {
	return FromOrg(permission.Org(key, name, description))
}

// NewApp validates app declarations and merges the internal app built-ins.
func NewApp(declarations []permission.AppPermission) (*Catalog, error) {
	definitions := make([]Definition, 0, len(declarations))
	for _, p := range declarations {
		definitions = append(definitions, FromApp(p))
	}
	return newScope(permission.ScopeApp, definitions)
}

// NewOrg validates org declarations and merges the internal org built-ins.
func NewOrg(declarations []permission.OrgPermission) (*Catalog, error) {
	definitions := make([]Definition, 0, len(declarations))
	for _, p := range declarations {
		definitions = append(definitions, FromOrg(p))
	}
	return newScope(permission.ScopeOrg, definitions)
}

// FromConfig combines the same per-scope paths used by config validation.
func FromConfig(appDeclarations []permission.AppPermission, orgDeclarations []permission.OrgPermission) (*Catalog, error) {
	appCatalog, err := NewApp(appDeclarations)
	if err != nil {
		return nil, err
	}
	orgCatalog, err := NewOrg(orgDeclarations)
	if err != nil {
		return nil, err
	}
	c := &Catalog{byKey: make(map[string]Definition), libraryVersion: release.Version}
	for _, catalog := range []*Catalog{appCatalog, orgCatalog} {
		for _, p := range catalog.Entries() {
			if err := c.add(p); err != nil {
				return nil, err
			}
		}
	}
	return c, nil // app then org, each already sorted by key.
}

// Catalog is immutable after construction and safe for concurrent checks.
type Catalog struct {
	libraryVersion string
	entries        []Definition
	byKey          map[string]Definition
}

func identity(scope permission.Scope, key string) string { return string(scope) + ":" + key }

// New validates developer declarations before any database work.
func New(declarations []Definition) (*Catalog, error) { return newScope("", declarations) }

func newScope(scope permission.Scope, declarations []Definition) (*Catalog, error) {
	c := &Catalog{byKey: make(map[string]Definition), libraryVersion: release.Version}
	for _, p := range declarations {
		if scope != "" && p.Scope != scope {
			return nil, fmt.Errorf("permissions: wrong scope for %q", p.Key)
		}
		if strings.HasPrefix(p.Key, "goauth.app.") || strings.HasPrefix(p.Key, "goauth.org.") {
			return nil, fmt.Errorf("permissions: reserved key %q", p.Key)
		}
		if err := c.add(p); err != nil {
			return nil, err
		}
	}
	for _, p := range Builtins() {
		if scope != "" && p.Scope != scope {
			continue
		}
		if err := c.add(p); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(c.entries, func(a, b Definition) int {
		return strings.Compare(identity(a.Scope, a.Key), identity(b.Scope, b.Key))
	})
	return c, nil
}

func (c *Catalog) add(p Definition) error {
	if p.Scope != permission.ScopeApp && p.Scope != permission.ScopeOrg {
		return fmt.Errorf("permissions: invalid scope for %q", p.Key)
	}
	if len(p.Key) > 160 || !keyPattern.MatchString(p.Key) {
		return fmt.Errorf("permissions: invalid key %q", p.Key)
	}
	if strings.HasPrefix(p.Key, "goauth.app.") && p.Scope != permission.ScopeApp || strings.HasPrefix(p.Key, "goauth.org.") && p.Scope != permission.ScopeOrg {
		return fmt.Errorf("permissions: wrong scope for %q", p.Key)
	}
	if !utf8.ValidString(p.Name) || !utf8.ValidString(p.Description) || strings.TrimSpace(p.Name) == "" || utf8.RuneCountInString(p.Name) > 120 || len(p.Description) > 4096 {
		return fmt.Errorf("permissions: invalid metadata for %q", p.Key)
	}
	id := identity(p.Scope, p.Key)
	if _, ok := c.byKey[id]; ok {
		return fmt.Errorf("permissions: duplicate key %q in %s scope", p.Key, p.Scope)
	}
	seen := map[Role]bool{}
	for _, role := range p.DefaultRoles {
		if seen[role] || !DefaultRoleAllowed(p, role) {
			return fmt.Errorf("permissions: invalid default role %q for %q", role, p.Key)
		}
		seen[role] = true
	}
	p.DefaultRoles = append([]Role(nil), p.DefaultRoles...)
	c.entries = append(c.entries, p)
	c.byKey[id] = p
	return nil
}

// DefaultRoleAllowed defines the baseline grant boundary. New library permissions
// are denied to user/member until explicitly added to their read allow-list.
func DefaultRoleAllowed(p Definition, role Role) bool {
	business := !strings.HasPrefix(p.Key, "goauth.")
	switch role {
	case RoleAppUser:
		return p.Scope == permission.ScopeApp && business
	case RoleOrgAdmin:
		return p.Scope == permission.ScopeOrg && !OwnerOnlyOrg(p.Key)
	case RoleOrgMember:
		return p.Scope == permission.ScopeOrg && (business || p.Key == "goauth.org.organization.read" || p.Key == "goauth.org.members.read")
	}
	return false
}

// Lookup checks identity only; caller metadata never supplies authority.
func (c *Catalog) Lookup(scope permission.Scope, key string) (Definition, bool) {
	if c == nil {
		return Definition{}, false
	}
	p, ok := c.byKey[identity(scope, key)]
	p.DefaultRoles = append([]Role(nil), p.DefaultRoles...)
	return p, ok
}

// Entries returns an independently owned, sorted snapshot.
func (c *Catalog) Entries() []Definition {
	if c == nil {
		return nil
	}
	out := slices.Clone(c.entries)
	for i := range out {
		out[i].DefaultRoles = slices.Clone(out[i].DefaultRoles)
	}
	return out
}

// Default returns the validated built-in catalog.
func Default() *Catalog {
	c, err := New(nil)
	if err != nil {
		panic(err)
	}
	return c
}

// ValidKey reports the shared permission key grammar.
func ValidKey(key string) bool { return len(key) <= 160 && keyPattern.MatchString(key) }

// Fingerprint includes the library release, all merged code-owned metadata,
// and current creation defaults.
func (c *Catalog) Fingerprint() string {
	type entry struct {
		Scope                  permission.Scope
		Key, Name, Description string
		Defaults               []Role
	}
	entries := []entry{}
	for _, p := range c.Entries() {
		slices.Sort(p.DefaultRoles)
		entries = append(entries, entry{p.Scope, p.Key, p.Name, p.Description, p.DefaultRoles})
	}
	data, _ := json.Marshal(struct {
		LibraryVersion string
		Entries        []entry
	}{c.libraryVersion, entries}) // Only strings/slices; encoding cannot fail.
	return fmt.Sprintf("%x", sha256.Sum256(append([]byte("catalog-v3\n"), data...)))
}

// DefaultKeys reads the current binary, never a historical SQL policy.
func (c *Catalog) DefaultKeys(role Role) []string {
	keys := []string{}
	for _, p := range c.entries {
		if slices.Contains(p.DefaultRoles, role) {
			keys = append(keys, p.Key)
		}
	}
	return keys
}

// OwnerOnlyOrg identifies operations that cannot be delegated through any role.
func OwnerOnlyOrg(key string) bool { return key == "goauth.org.organization.delete" }
