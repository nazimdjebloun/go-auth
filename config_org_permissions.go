package goauth

import (
	"strings"

	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/permission"
)

// OrgPermissionsConfig enables organization roles and the shared org permission catalog.
type OrgPermissionsConfig struct {
	// Permissions are developer declarations; library operations are always merged internally.
	Permissions          []permission.OrgPermission
	Enable               bool
	EnableManagementHTTP bool
}

// WithOrgPermissions is independent of app permissions and requires organizations.
func WithOrgPermissions(cfg OrgPermissionsConfig) Option {
	return func(c *Config) { c.orgPermissions = cloneOrgPermissions(cfg) }
}
func (c *Config) validateOrgPermissions() []error {
	var errs []error
	if _, err := permissioncatalog.NewOrg(c.orgPermissions.Permissions); err != nil {
		errs = append(errs, configIssue("OrgPermissions.Permissions", ConfigInvalid, "%s", strings.TrimPrefix(err.Error(), "permissions: ")))
	}
	if c.orgPermissions.Enable && !c.organizations.Enable {
		errs = append(errs, configIssue("OrgPermissions.Enable", ConfigDependency, "requires Organizations.Enable"))
	}
	if c.browserEnabled() && c.orgPermissions.EnableManagementHTTP && !c.orgPermissions.Enable {
		errs = append(errs, configIssue(
			"OrgPermissions.EnableManagementHTTP", ConfigDependency,
			"requires OrgPermissions.Enable",
		))
	}
	return errs
}

func cloneOrgPermissions(cfg OrgPermissionsConfig) OrgPermissionsConfig {
	cfg.Permissions = append([]permission.OrgPermission(nil), cfg.Permissions...)
	for i := range cfg.Permissions {
		cfg.Permissions[i].DefaultRoles = append([]permission.OrgDefaultRole(nil), cfg.Permissions[i].DefaultRoles...)
	}
	return cfg
}
