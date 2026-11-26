package httproutes

import (
	"net/http"
	"sync"
)

// Route describes one built-in route independently of the configuration.
type Route struct {
	Pattern     string
	RateLimited bool // wrapped by the rate limiter
}

// rateLimited marks a handler that Build wrapped with the rate limiter.
type rateLimited struct{ http.Handler }

// AllRoutes returns every built-in route across all route groups, whether or
// not the current configuration enables them. Rate-limit configuration is
// validated against it, so a pattern naming a route go-auth never mounts, or
// a route without a limiter, is reported instead of silently ignored.
var AllRoutes = sync.OnceValue(func() []Route {
	identity := func(next http.Handler) http.Handler { return next }
	operation := func(string) func(http.Handler) http.Handler { return identity }
	// Build only wraps handlers and never calls them, so nil handler sets are
	// safe here. CORS is the identity, which leaves the limiter outermost.
	entries := Build(Features{
		EmailChange: true, OrgPermissions: true, OrgPermissionManagement: true,
		AppPermissions: true, AppPermissionManagement: true, EmailRegistration: true,
		Invite: true, OAuth: true, Organizations: true,
	}, nil, nil, Middleware{
		AuthPending: identity, OrgOperation: operation, AppOperation: operation,
		CORS: identity, CSRFToken: identity, CSRF: identity, Auth: identity, Admin: identity,
		OrgMember: identity, OrgAdmin: identity, OrgOwner: identity,
		RateLimit: func(next http.Handler) http.Handler { return rateLimited{next} },
	})
	all := make([]Route, 0, len(entries))
	for _, entry := range entries {
		_, limited := entry.Handler.(rateLimited)
		all = append(all, Route{Pattern: entry.Pattern, RateLimited: limited})
	}
	return all
})
