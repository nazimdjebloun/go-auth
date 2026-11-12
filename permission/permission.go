// Package permission declares application and organization permissions in code.
package permission

// Scope separates global application access from organization membership access.
type Scope string

const (
	AppScope Scope = "app"
	OrgScope Scope = "org"
)

// Role identifies an existing built-in role eligible for insertion-time defaults.
type Role string

const (
	AppUser   Role = "app:user"
	OrgAdmin  Role = "org:admin"
	OrgMember Role = "org:member"
)

// AppPermission declares an app permission through AppPermissionsConfig.Permissions.
// Its identity is Key within app scope; names and descriptions come from code.
type AppPermission struct {
	Key           string `json:"key"`
	Name          string `json:"name"`
	Description   string `json:"description"`
	DefaultRoles  []Role `json:"-"`
	appPermission bool
}

// OrgPermission declares a shared org permission through OrgPermissionsConfig.Permissions.
// Distinct private markers also prevent explicit conversion between scope types.
type OrgPermission struct {
	Key           string `json:"key"`
	Name          string `json:"name"`
	Description   string `json:"description"`
	DefaultRoles  []Role `json:"-"`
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
func (p AppPermission) DefaultFor(roles ...Role) AppPermission {
	p.DefaultRoles = append([]Role(nil), roles...)
	return p
}

// DefaultFor selects current org admin/member defaults at org creation. Existing
// orgs receive them only on first insertion; sync never undoes a revocation.
func (p OrgPermission) DefaultFor(roles ...Role) OrgPermission {
	p.DefaultRoles = append([]Role(nil), roles...)
	return p
}
