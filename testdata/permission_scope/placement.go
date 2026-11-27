// Intentionally fails compilation: each config accepts only its scope's type,
// and each scope's DefaultFor accepts only its scope's roles.
package permission_scope

import (
	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/permission"
)

var wrongApp = goauth.AppPermissionsConfig{Permissions: []permission.AppPermission{
	permission.Org("projects.read", "Org", ""),
}}
var wrongOrg = goauth.OrgPermissionsConfig{Permissions: []permission.OrgPermission{
	permission.App("projects.read", "App", ""),
}}
var wrongAppDefault = permission.App("projects.read", "App", "").DefaultFor(permission.OrgMember)
var wrongOrgDefault = permission.Org("projects.read", "Org", "").DefaultFor(permission.AppUser)
