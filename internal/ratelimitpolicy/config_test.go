package ratelimitpolicy

import (
	"testing"

	"github.com/nazimdjebloun/go-auth/internal/routes"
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

// A store starts a cleanup goroutine, so Defaults must leave it to New.
func TestDefaultsLeaveStoreNil(t *testing.T) {
	if got := Defaults().Store; got != nil {
		t.Errorf("Defaults().Store = %T, want nil", got)
	}
}
