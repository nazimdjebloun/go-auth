package goauth

import (
	"regexp"
	"strings"

	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/permission"
)

// AppPermissionsConfig opts into one application role per account. Definitions
// are synchronized from code; role grants remain operational SQL state.
type AppPermissionsConfig struct {
	// Permissions are developer declarations; library operations are always merged internally.
	Permissions           []permission.AppPermission
	Enabled               bool
	EnabledManagementHTTP bool
	DefaultRoleSlug       string
}

// WithAppPermissions enables application authorization independently of organizations.
func WithAppPermissions(cfg AppPermissionsConfig) Option {
	return Option{func(c *Config) { c.appPermissions = cloneAppPermissions(cfg) }}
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
		errs = append(errs, configIssue("AppPermissions.Permissions", ConfigInvalid, "%s", strings.TrimPrefix(err.Error(), "permissions: ")))
	}
	if c.browserEnabled() && c.appPermissions.EnabledManagementHTTP && !c.appPermissions.Enabled {
		errs = append(errs, configIssue(
			"AppPermissions.EnabledManagementHTTP", ConfigDependency,
			"requires AppPermissions.Enabled",
		))
	}
	if c.appPermissions.DefaultRoleSlug != "" && (!appRoleSlugPattern.MatchString(c.appPermissions.DefaultRoleSlug) || c.appPermissions.DefaultRoleSlug == "admin") {
		errs = append(errs, configIssue(
			"AppPermissions.DefaultRoleSlug", ConfigInvalid,
			"must be a canonical non-admin role slug",
		))
	}
	return errs
}

func cloneAppPermissions(cfg AppPermissionsConfig) AppPermissionsConfig {
	cfg.Permissions = append([]permission.AppPermission(nil), cfg.Permissions...)
	for i := range cfg.Permissions {
		cfg.Permissions[i].DefaultRoles = append([]permission.AppDefaultRole(nil), cfg.Permissions[i].DefaultRoles...)
	}
	return cfg
}
