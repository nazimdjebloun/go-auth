package goauth

import "testing"

func TestAppPermissionConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name    string
		input   AppPermissionsConfig
		invalid bool
	}{
		{"disabled", AppPermissionsConfig{}, false},
		{"enabled", AppPermissionsConfig{Enabled: true, EnabledManagementHTTP: true}, false},
		{"management without feature", AppPermissionsConfig{EnabledManagementHTTP: true}, true},
		{"admin signup default", AppPermissionsConfig{Enabled: true, DefaultRoleSlug: "admin"}, true},
		{"noncanonical default", AppPermissionsConfig{Enabled: true, DefaultRoleSlug: "Support"}, true},
		{"custom signup default", AppPermissionsConfig{Enabled: true, DefaultRoleSlug: "support"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			WithAppPermissions(tc.input).apply(&cfg)
			cfg.applyAppPermissionDefaults()
			if got := len(cfg.validateAppPermissions()) > 0; got != tc.invalid {
				t.Fatalf("invalid=%v, want %v", got, tc.invalid)
			}
			if tc.input.DefaultRoleSlug == "" && cfg.appPermissions.DefaultRoleSlug != "user" {
				t.Fatal("missing baseline default")
			}
		})
	}
}
