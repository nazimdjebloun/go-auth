package goauth

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/internal/handler"
	"github.com/nazimdjebloun/go-auth/internal/httproutes"
	"github.com/nazimdjebloun/go-auth/ratelimit"
	"github.com/nazimdjebloun/go-auth/routes"
)

// The routes package is public, so its list must be exactly what go-auth can
// mount: a route without a constant cannot be named safely, and a constant
// without a route makes Auth.Handler return false for a name that compiles.
func TestRouteConstantsMatchMountedRoutes(t *testing.T) {
	declared := declaredRoutes(t)
	byPattern := map[string]string{}
	for name, pattern := range declared {
		if other, dup := byPattern[pattern]; dup {
			t.Errorf("%s and %s both name %q", name, other, pattern)
		}
		byPattern[pattern] = name
	}
	identity := func(next http.Handler) http.Handler { return next }
	operation := func(string) func(http.Handler) http.Handler { return identity }
	mw := httproutes.Middleware{
		AuthPending: identity, OrgOperation: operation, AppOperation: operation,
		CORS: identity, RateLimit: identity, CSRFToken: identity, CSRF: identity, Auth: identity, Admin: identity,
		OrgMember: identity, OrgAdmin: identity, OrgOwner: identity,
	}
	all := httproutes.Features{
		EmailChange: true, OrgPermissions: true, OrgPermissionManagement: true, AppPermissions: true,
		AppPermissionManagement: true, EmailRegistration: true, Invite: true, OAuth: true, Organizations: true,
	}
	mounted := map[string]bool{}
	for _, entry := range httproutes.Build(all, &handler.Handler{}, &handler.OAuthHandlers{}, mw) {
		mounted[entry.Pattern] = true
		if _, named := byPattern[entry.Pattern]; !named {
			t.Errorf("mounted route %q has no constant in package routes", entry.Pattern)
		}
	}
	for pattern, name := range byPattern {
		if !mounted[pattern] {
			t.Errorf("routes.%s = %q is never mounted", name, pattern)
		}
	}
}

// Every /admin/ route is named Admin..., so a name says when a route needs an
// administrator. AdminLogin is the one Admin route outside /admin/: it is how
// an administrator signs in.
func TestRouteConstantNamesMarkAdministratorRoutes(t *testing.T) {
	for name, pattern := range declaredRoutes(t) {
		admin := appIsAdministrativeRoute(pattern)
		if admin != strings.HasPrefix(name, "Admin") && name != "AdminLogin" {
			t.Errorf("routes.%s = %q: names start with Admin exactly when the path is under /admin/", name, pattern)
		}
	}
}

// The documented examples: constants are accepted wherever a pattern is.
func TestRouteConstantsNameRoutesInConfiguration(t *testing.T) {
	cfg, err := NewConfig(minimalOpts(WithRateLimit(RateLimitConfig{
		Routes:         map[string]ratelimit.Rate{routes.CreateOrgInvite: {Requests: 20, Window: time.Hour}, routes.Login: {Requests: 10, Window: time.Minute}},
		DisabledRoutes: []string{routes.Me},
	}))...)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.rateLimit.Routes["POST /auth/login"].Requests != 10 || cfg.rateLimit.DisabledRoutes[0] != "GET /auth/me" {
		t.Fatalf("constants did not resolve to their patterns: %+v", cfg.rateLimit)
	}
	a := buildAuth(t, minimalOpts()...)
	if h, ok := a.Handler(routes.Login); !ok || h == nil {
		t.Fatal("Handler(routes.Login) found no route")
	}
	if _, ok := a.Handler(routes.CreateOrg); ok {
		t.Fatal("Handler returned an organization route with organizations disabled")
	}
}
