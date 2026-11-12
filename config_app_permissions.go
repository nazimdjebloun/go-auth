package goauth

import (
	"regexp"

	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/permission"
)

// AppPermissionsConfig opts into one application role per account. Definitions
// are synchronized from code; role grants remain operational SQL state.
type AppPermissionsConfig struct {
	// Permissions are developer declarations; library operations are always merged internally.
	Permissions          []permission.AppPermission
	Enable               bool
	EnableManagementHTTP bool
	DefaultRoleSlug      string
}

// WithAppPermissions enables application authorization independently of organizations.
func WithAppPermissions(cfg AppPermissionsConfig) Option {
	return func(c *Config) { c.appPermissions = cloneAppPermissions(cfg) }
}

func (c *Config) applyAppPermissionDefaults() {
	if c.appPermissions.DefaultRoleSlug == "" {
		c.appPermissions.DefaultRoleSlug = "user"
	}
}

var appRoleSlugPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,79}$`)

func (c *Config) validateAppPermissions() []error {
	var errs []error
	if _, err := permissioncatalog.NewApp(c.appPermissions.Permissions); err != nil {
		errs = append(errs, configIssue("AppPermissions.Permissions", ConfigInvalid, "%s", err))
	}
	if c.browserEnabled() && c.appPermissions.EnableManagementHTTP && !c.appPermissions.Enable {
		errs = append(errs, configIssue(
			"AppPermissions.EnableManagementHTTP", ConfigDependency,
			"app_permissions: management HTTP requires Enable",
		))
	}
	if c.appPermissions.DefaultRoleSlug != "" && (!appRoleSlugPattern.MatchString(c.appPermissions.DefaultRoleSlug) || c.appPermissions.DefaultRoleSlug == "admin") {
		errs = append(errs, configIssue(
			"AppPermissions.DefaultRoleSlug", ConfigInvalid,
			"app_permissions: DefaultRoleSlug must be a canonical non-admin role slug",
		))
	}
	return errs
}

func cloneAppPermissions(cfg AppPermissionsConfig) AppPermissionsConfig {
	cfg.Permissions = append([]permission.AppPermission(nil), cfg.Permissions...)
	for i := range cfg.Permissions {
		cfg.Permissions[i].DefaultRoles = append([]permission.Role(nil), cfg.Permissions[i].DefaultRoles...)
	}
	return cfg
}
