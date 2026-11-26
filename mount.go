package goauth

import (
	"net/http"
	"strings"
)

// Mount registers every enabled route onto mux. It requires a real
// *http.ServeMux (Go 1.22+'s pattern syntax, e.g. "GET /admin/users/{id}")
// because route handlers read path parameters with r.PathValue, which only
// ServeMux populates — mounting the same handlers on chi, gin, echo, or any
// router that doesn't call r.SetPathValue itself will 404 or read an empty
// ID on every parameterized route, with no error at mount time. Bridge to
// another router by having it populate PathValue before calling into these
// handlers, or use Auth.RequireAuth/RequireAdmin/RequireOrg plus
// auth.Services().* directly and write your own routing layer.
// Mount returns ErrHTTPDisabled without registering anything in service-only
// mode. Browser-mode registration errors, such as duplicate patterns, panic
// according to ServeMux's normal setup contract.
func (a *Auth) Mount(mux *http.ServeMux) error {
	if !a.cfg.browserEnabled() {
		return ErrHTTPDisabled
	}
	// All middleware (CORS, rate limit, csrf token, origin check, auth, admin)
	// is already baked into a.routes — CORS outermost so preflight OPTIONS
	// short-circuits before rate limiting. Mount only registers each route and
	// its exact OPTIONS twin, so no outer CORS wrapper is needed; one is
	// harmless because CORS layers add Vary once and preflight exits at the
	// outermost layer.
	for _, e := range a.routes {
		mux.Handle(e.Pattern, e.Handler)
		a.registerPreflight(mux, e.Pattern, e.Handler)
	}
	return nil
}

// Handler returns the fully wrapped handler for an enabled canonical route
// pattern, such as "POST /auth/login". It returns false for disabled features
// and unknown patterns. The returned handler sets Request.Pattern to the
// canonical pattern for per-route rate limiting. A custom router must still
// set PathValue for each parameterized path segment before calling it.
// Service-only instances return nil, false for every pattern.
func (a *Auth) Handler(pattern string) (http.Handler, bool) {
	if !a.cfg.browserEnabled() {
		return nil, false
	}
	for _, e := range a.routes {
		if e.Pattern == pattern {
			h := e.Handler
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				request := *r
				request.Pattern = pattern
				h.ServeHTTP(w, &request)
			}), true
		}
	}
	return nil, false
}

// registerPreflight registers the exact OPTIONS twin of a method-specific
// pattern so browser preflights reach that route's CORS layer. It is never a
// catch-all: preflights for paths registered without Mount or Handle still get
// ServeMux's ordinary 404 or 405. Preflight is method-agnostic, so a path
// shared by several methods (GET and DELETE /auth/sessions), or by Mount and
// Handle on one mux, registers its twin once; any route sharing the path
// answers it, because CORS returns 204 before the route's handler runs.
func (a *Auth) registerPreflight(mux *http.ServeMux, pattern string, h http.Handler) {
	if len(a.cfg.browser.AllowedOrigins) == 0 {
		return
	}
	i := strings.IndexAny(pattern, " \t")
	if i <= 0 {
		return // a methodless pattern already receives OPTIONS
	}
	path := strings.TrimLeft(pattern[i+1:], " \t")
	a.preflightMu.Lock()
	if a.preflightPaths == nil {
		a.preflightPaths = make(map[*http.ServeMux]map[string]bool)
	}
	paths := a.preflightPaths[mux]
	if paths == nil {
		paths = make(map[string]bool)
		a.preflightPaths[mux] = paths
	}
	registered := paths[path]
	paths[path] = true
	a.preflightMu.Unlock()
	if !registered && pattern[:i] != http.MethodOptions {
		mux.Handle(http.MethodOptions+" "+path, h)
	}
}
