package goauth

import (
	"strings"

	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/permission"
)

// OrgPermissionsConfig enables organization roles and the shared org permission catalog.
type OrgPermissionsConfig struct {
	// Permissions are developer declarations; library operations are always merged internally.
	Permissions           []permission.OrgPermission
	Enabled               bool
	EnabledManagementHTTP bool
}

// WithOrgPermissions is independent of app permissions and requires organizations.
func WithOrgPermissions(cfg OrgPermissionsConfig) Option {
	return Option{func(c *Config) { c.orgPermissions = cloneOrgPermissions(cfg) }}
}
func (c *Config) validateOrgPermissions() []error {
	var errs []error
	if _, err := permissioncatalog.NewOrg(c.orgPermissions.Permissions); err != nil {
		errs = append(errs, configIssue("OrgPermissions.Permissions", ConfigInvalid, "%s", strings.TrimPrefix(err.Error(), "permissions: ")))
	}
	if c.orgPermissions.Enabled && !c.organizations.Enabled {
		errs = append(errs, configIssue("OrgPermissions.Enabled", ConfigDependency, "requires Organizations.Enabled"))
	}
	if c.browserEnabled() && c.orgPermissions.EnabledManagementHTTP && !c.orgPermissions.Enabled {
		errs = append(errs, configIssue(
			"OrgPermissions.EnabledManagementHTTP", ConfigDependency,
			"requires OrgPermissions.Enabled",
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
