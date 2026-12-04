package ratelimitpolicy

import (
	"testing"

	"github.com/nazimdjebloun/go-auth/routes"
)

func TestDefaultsCoverTheSensitiveRoutes(t *testing.T) {
	cfg := Defaults()
	if !cfg.Enabled || cfg.IPv6Subnet != 64 || cfg.Default.Requests <= 0 {
		t.Fatalf("Defaults() = enabled %v, IPv6Subnet %d, Default %v", cfg.Enabled, cfg.IPv6Subnet, cfg.Default)
	}
	for _, route := range []string{routes.Login, routes.AdminLogin, routes.ForgotPassword} {
		if _, ok := cfg.Routes[route]; !ok {
			t.Errorf("Defaults() has no limit for %s", route)
		}
	}
}

// Routes that verify the caller's current password are a guessing oracle for
// anyone holding a stolen session cookie; Default's 60 a minute is too many.
func TestDefaultsLimitCurrentPasswordChecks(t *testing.T) {
	cfg := Defaults()
	for _, route := range []string{routes.ChangePassword, routes.DeleteAccount, routes.DisableTwoFactor} {
		rate, ok := cfg.Routes[route]
		if !ok {
			t.Errorf("Defaults() has no limit for %s; it falls back to Default", route)
			continue
		}
		perMinute := float64(rate.Requests) / rate.Window.Minutes()
		if perMinute > 5 {
			t.Errorf("Defaults() allows %v for %s, want at most 5 a minute", rate, route)
		}
	}
}

// A store starts a cleanup goroutine, so Defaults must leave it to New.
func TestDefaultsLeaveStoreNil(t *testing.T) {
	if got := Defaults().Store; got != nil {
		t.Errorf("Defaults().Store = %T, want nil", got)
	}
}
