package goauth

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/internal/httproutes"
	"github.com/nazimdjebloun/go-auth/internal/ratelimitpolicy"
	"github.com/nazimdjebloun/go-auth/ratelimit"
	"github.com/nazimdjebloun/go-auth/routes"
)

func rateRouteIssues(t *testing.T, opts ...Option) []ConfigIssue {
	t.Helper()
	_, err := NewConfig(append(validConfigOpts(), opts...)...)
	if err == nil {
		return nil
	}
	var failure *ConfigError
	if !errors.As(err, &failure) {
		t.Fatalf("unstructured error: %v", err)
	}
	return failure.Issues
}

func TestRateLimitLibraryPatternsRejectNearMisses(t *testing.T) {
	rate := ratelimit.Rate{Requests: 5, Window: time.Minute}
	for _, tc := range []struct {
		name, pattern, want string
	}{
		{"typo", "POST /auth/logn", `matches no rate-limited go-auth route (did you mean "POST /auth/login"?)`},
		{"missing letter", "POST /auth/regster", `(did you mean "POST /auth/register"?)`},
		{"admin typo", "GET /admin/user", `(did you mean "GET /admin/users"?)`},
		{"admin bulk typo", "POST /admin/users/bulk/bann", `(did you mean "POST /admin/users/bulk/ban"?)`},
		{"trailing slash", "GET /auth/orgs/{orgID}/members/{$}", `(did you mean "GET /auth/orgs/{orgID}/members"?)`},
		{"route without limiter", "GET /auth/csrf-token", "names a go-auth route without a rate limiter, so the entry never applies"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issues := rateRouteIssues(t, WithRateLimit(RateLimitConfig{Routes: map[string]ratelimit.Rate{tc.pattern: rate}}))
			// The field names the entry, so a table of overrides shows which one is wrong.
			field := "RateLimit.Routes[" + strconv.Quote(tc.pattern) + "]"
			if len(issues) != 1 || issues[0].Field != field || issues[0].Code != ConfigInvalid || !strings.Contains(issues[0].Message, tc.want) {
				t.Fatalf("issues=%+v", issues)
			}
		})
	}

	// Logout, the name change, session revocation and OAuth unlink took no
	// limiter before v0.5.9; they now fall back to Default and accept
	// overrides, including with renamed wildcards.
	for _, pattern := range []string{routes.Logout, routes.ChangeName, "DELETE /auth/sessions/{id}", routes.RevokeManySessions, routes.RevokeAllSessions, routes.UnlinkOAuth} {
		if issues := rateRouteIssues(t, WithRateLimit(RateLimitConfig{Routes: map[string]ratelimit.Rate{pattern: rate}})); len(issues) != 0 {
			t.Errorf("Routes[%s]: issues=%+v", pattern, issues)
		}
		if issues := rateRouteIssues(t, WithRateLimit(RateLimitConfig{DisabledRoutes: []string{pattern}})); len(issues) != 0 {
			t.Errorf("DisabledRoutes %s: issues=%+v", pattern, issues)
		}
	}

	issues := rateRouteIssues(t, WithRateLimit(RateLimitConfig{DisabledRoutes: []string{"POST /auth/login", "POST /auth/refesh"}}))
	if len(issues) != 1 || issues[0].Field != "RateLimit.DisabledRoutes[1]" ||
		issues[0].Message != `"POST /auth/refesh" matches no rate-limited go-auth route (did you mean "POST /auth/refresh"?)` {
		t.Fatalf("exemption issues=%+v", issues)
	}

	// A control character in the pattern is quoted, never written raw.
	issues = rateRouteIssues(t, WithRateLimit(RateLimitConfig{Routes: map[string]ratelimit.Rate{"POST /auth/log\nn": rate}}))
	if len(issues) != 1 || issues[0].Field != `RateLimit.Routes["POST /auth/log\nn"]` || strings.ContainsAny(issues[0].Field+issues[0].Message, "\r\n") {
		t.Fatalf("control character issues=%+v", issues)
	}
}

func TestQuotePatternBoundsLength(t *testing.T) {
	if got := quotePattern(strings.Repeat("a", 300)); len(got) != 125 || !strings.HasSuffix(got, `"...`) {
		t.Fatalf("got %d bytes: %s", len(got), got)
	}
}

// Applications may register their own routes under /auth/ and /admin/, so a
// pattern that is not a near miss of a go-auth route is accepted.
func TestRateLimitLibraryPatternsAcceptOverlapsAndApplicationRoutes(t *testing.T) {
	rate := ratelimit.Rate{Requests: 5, Window: time.Minute}
	for _, pattern := range []string{
		routes.Login,
		"POST /auth/",                     // every POST under /auth/
		"/auth/{rest...}",                 // methodless subtree
		"/admin/",                         // admin subtree
		"POST /auth/orgs/{id}/{rest...}",  // wildcard subtree
		"POST /auth/orgs/0193/invites",    // one organization
		"GET /auth/oauth/github/callback", // one provider
		"POST /auth/email/change/request", // feature disabled in this config
		"api.example.com/auth/login",      // host-qualified
		"POST /widgets/{id}",              // outside /auth/ and /admin/
		"GET /authentication/settings",    // outside /auth/ and /admin/
		// Application routes under go-auth's prefixes:
		"GET /admin/reports",
		"POST /admin/billing/invoices/{id}/refund",
		"POST /auth/my-sso/callback",
		"GET /auth/login",               // the app's own login page; go-auth handles POST
		"PUT /admin/users/{id}/role",    // another method on a go-auth path
		"GET /auth/profile",             // not close to any go-auth route
		"/auth/sessions/{id}/{rest...}", // overlaps no go-auth route exactly
	} {
		if issues := rateRouteIssues(t, WithRateLimit(RateLimitConfig{Routes: map[string]ratelimit.Rate{pattern: rate}})); len(issues) != 0 {
			t.Errorf("%s rejected: %+v", pattern, issues)
		}
	}
	if issues := rateRouteIssues(t, WithRateLimit(RateLimitConfig{DisabledRoutes: []string{"POST /auth/login", "/admin/{rest...}", "GET /admin/health"}})); len(issues) != 0 {
		t.Errorf("exemptions rejected: %+v", issues)
	}
}

// Wildcard names do not distinguish ServeMux routes, so an override spelled
// with other names replaces the default entry instead of conflicting with it.
func TestRateLimitOverrideWithOtherWildcardNamesReplacesTheDefault(t *testing.T) {
	rate := ratelimit.Rate{Requests: 1, Window: time.Minute}
	cfg, err := NewConfig(append(validConfigOpts(), WithRateLimit(RateLimitConfig{Routes: map[string]ratelimit.Rate{"DELETE /admin/users/{id}": rate}}))...)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := cfg.rateLimit.Routes["DELETE /admin/users/{id}"]; !ok || got != rate {
		t.Fatalf("override missing: %+v", cfg.rateLimit.Routes)
	}
	if _, ok := cfg.rateLimit.Routes[routes.AdminDeleteUser]; ok {
		t.Fatalf("default entry %s kept beside the override", routes.AdminDeleteUser)
	}

	// Two entries of the caller's own for one route both stay; the issue
	// names them.
	issues := rateRouteIssues(t, WithRateLimit(RateLimitConfig{Routes: map[string]ratelimit.Rate{
		"DELETE /admin/users/{id}": rate, "DELETE /admin/users/{userID}": rate,
	}}))
	want := `names the same route as "DELETE /admin/users/{id}"; wildcard names do not tell routes apart, so keep one entry`
	if len(issues) != 1 || issues[0].Field != `RateLimit.Routes["DELETE /admin/users/{userID}"]` || issues[0].Message != want {
		t.Fatalf("issues=%+v", issues)
	}
}

// The validation list comes from the real route table, so it cannot drift
// from what Mount registers.
func TestAllRoutesReflectsRateLimitWrapping(t *testing.T) {
	limited := map[string]bool{}
	for _, route := range httproutes.AllRoutes() {
		limited[route.Pattern] = route.RateLimited()
	}
	for pattern, want := range map[string]bool{
		routes.Login: true, routes.RefreshSession: true, routes.OAuthCallbackPost: true,
		routes.CreateOrgInvite: true, routes.AdminListUsers: true,
		routes.Logout: true, routes.ChangeName: true, routes.RevokeSession: true,
		routes.RevokeManySessions: true, routes.RevokeAllSessions: true, routes.UnlinkOAuth: true,
		routes.CSRFToken: false,
	} {
		if got, ok := limited[pattern]; !ok || got != want {
			t.Errorf("%s: limited=%t present=%t, want limited=%t", pattern, got, ok, want)
		}
	}
	for pattern := range ratelimitpolicy.Defaults().Routes {
		if !limited[pattern] {
			t.Errorf("default rate for %s never applies: the route has no rate limiter", pattern)
		}
	}
}
