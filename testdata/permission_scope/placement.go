// Intentionally fails compilation: each config accepts only its scope's type.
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
