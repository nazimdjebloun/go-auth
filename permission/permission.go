// Package permission declares application and organization permissions in code.
package permission

// Scope separates global application access from organization membership access.
type Scope string

// The two permission scopes.
const (
	ScopeApp Scope = "app"
	ScopeOrg Scope = "org"
)

// AppDefaultRole is a built-in app role that AppPermission.DefaultFor can grant
// a permission to when the role is created.
type AppDefaultRole string

// AppUser is the built-in app user role.
const AppUser AppDefaultRole = "app:user"

// OrgDefaultRole is a built-in organization role that OrgPermission.DefaultFor
// can grant a permission to when an organization is created. The owner role
// already has full access, so only admin and member take defaults.
type OrgDefaultRole string

// The built-in organization roles that take defaults.
const (
	OrgAdmin  OrgDefaultRole = "org:admin"
	OrgMember OrgDefaultRole = "org:member"
)

// AppPermission declares an app permission through AppPermissionsConfig.Permissions.
// Its identity is Key within app scope; names and descriptions come from code.
type AppPermission struct {
	Key           string           `json:"key"`
	Name          string           `json:"name"`
	Description   string           `json:"description"`
	DefaultRoles  []AppDefaultRole `json:"-"`
	appPermission bool
}

// OrgPermission declares a shared org permission through OrgPermissionsConfig.Permissions.
// Distinct private markers also prevent explicit conversion between scope types.
type OrgPermission struct {
	Key           string           `json:"key"`
	Name          string           `json:"name"`
	Description   string           `json:"description"`
	DefaultRoles  []OrgDefaultRole `json:"-"`
	orgPermission bool
}

// App declares an application permission.
func App(key, name, description string) AppPermission {
	return AppPermission{Key: key, Name: name, Description: description}
}

// Org declares a permission from the shared organization catalog.
func Org(key, name, description string) OrgPermission {
	return OrgPermission{Key: key, Name: name, Description: description}
}

// DefaultFor selects current app-user defaults at role creation. Existing roles
// receive them only on the definition's first insertion; sync never regrants.
func (p AppPermission) DefaultFor(roles ...AppDefaultRole) AppPermission {
	p.DefaultRoles = append([]AppDefaultRole(nil), roles...)
	return p
}

// DefaultFor selects current org admin/member defaults at org creation. Existing
// orgs receive them only on first insertion; sync never undoes a revocation.
func (p OrgPermission) DefaultFor(roles ...OrgDefaultRole) OrgPermission {
	p.DefaultRoles = append([]OrgDefaultRole(nil), roles...)
	return p
}
