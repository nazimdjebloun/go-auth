package goauth

import (
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/nazimdjebloun/go-auth/internal/httperr"
	"github.com/nazimdjebloun/go-auth/permission"
)

// Handle registers pattern on mux with Protect's complete browser security
// chain, writing the pattern once so the router and the chain cannot disagree.
// Wrap next with authorization helpers as for Protect. Duplicate or invalid
// patterns panic at setup, as with ServeMux. Like Mount, Handle also registers
// the path's exact OPTIONS twin once per mux, so browser preflights reach the
// route's CORS layer without wrapping the mux; an explicit OPTIONS route for
// the same path conflicts with it.
func (a *Auth) Handle(mux *http.ServeMux, pattern string, next http.Handler) {
	if mux == nil {
		panic("goauth: Handle requires a ServeMux")
	}
	h := a.Protect(pattern, next)
	mux.Handle(pattern, h)
	a.registerPreflight(mux, pattern, h)
}

// HandleFunc is Handle for a handler function.
func (a *Auth) HandleFunc(mux *http.ServeMux, pattern string, next func(http.ResponseWriter, *http.Request)) {
	if next == nil {
		panic("goauth: HandleFunc requires a handler")
	}
	a.Handle(mux, pattern, http.HandlerFunc(next))
}

// Protect builds the complete browser security chain for an application route:
// CORS, the configured route rate limit, signed double-submit and origin checks,
// then session authentication and current email-verification policy.
//
// pattern uses ServeMux syntax, for example "POST /widgets/{id}". The wrapper
// populates Request.Pattern and PathValue even on a third-party router. In
// browser mode, invalid patterns or nil handlers panic at setup. A request whose
// path the pattern does not match means the router and pattern disagree: it
// gets a JSON 404 not_found and the first one logs an error naming both. A
// matching path with another method keeps ServeMux's 405. Service-only
// instances return a 503 http_disabled handler. On a ServeMux, prefer Handle,
// which writes the pattern once and registers its preflight route. On other
// method-based routers, route OPTIONS for the path to this wrapper, or wrap the
// router with Auth.CORS; nested CORS layers are harmless.
//
// Authorization remains explicit: pass RequireAppPermission, RequireAdmin or
// RequireOrg around next to run those checks after authentication.
func (a *Auth) Protect(pattern string, next http.Handler) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTP()
	}
	if next == nil {
		panic("goauth: Protect requires a handler")
	}
	limited := a.RateLimitWithPattern(pattern)
	mux := http.NewServeMux()
	mux.Handle(pattern, a.RequireCSRF(a.RequireAuth(next)))
	return a.CORS(a.reportPatternMismatch(pattern, mux, limited(mux)))
}

// reportPatternMismatch passes requests the pattern matches to next. A matching
// path with another method goes straight to mux for its 405 (no handler runs,
// so no rate budget is spent). A path the pattern cannot match reached this
// wrapper only because the caller's router routed it here, so it is a
// registration bug: answer with the JSON envelope and log it once.
func (a *Auth) reportPatternMismatch(pattern string, mux *http.ServeMux, next http.Handler) http.Handler {
	// ServeMux separates a method from the path with spaces or tabs.
	paths := mux
	if i := strings.IndexAny(pattern, " \t"); i > 0 {
		paths = http.NewServeMux()
		paths.Handle(strings.TrimLeft(pattern[i+1:], " \t"), http.NotFoundHandler())
	}
	var reported atomic.Bool
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, matched := mux.Handler(r); matched != "" {
			next.ServeHTTP(w, r)
			return
		}
		if _, matched := paths.Handler(r); matched != "" {
			mux.ServeHTTP(w, r)
			return
		}
		if reported.CompareAndSwap(false, true) {
			logger := a.cfg.logger
			if logger == nil {
				logger = slog.Default()
			}
			logger.Error("goauth: Protect pattern does not match the request its router sent; register the same pattern on the router, or use Auth.Handle to write it once",
				"pattern", pattern, "router_pattern", r.Pattern, "method", r.Method, "path", r.URL.Path)
		}
		httperr.Write(w, http.StatusNotFound, "not_found", "No route matches this request", a.cfg.logger)
	})
}

// ProtectOrgScope applies Protect's complete browser security chain, checks the
// live organization permission, and passes the authorized scope to next. The
// organization comes from the pattern's {orgID}; authentication runs once.
// It applies RequireOrgPermission's setup-time declaration check.
func (a *Auth) ProtectOrgScope(pattern string, key permission.OrgPermission, next OrgHandlerFunc) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTP()
	}
	return a.Protect(pattern, a.RequireOrgPermission(key)(a.orgScopeHandler(next)))
}

// ProtectActiveOrgScope is ProtectOrgScope for the authenticated session's active
// organization. A path or query organization cannot override that selection.
// It applies RequireOrgPermission's setup-time declaration check.
func (a *Auth) ProtectActiveOrgScope(pattern string, key permission.OrgPermission, next OrgHandlerFunc) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTP()
	}
	return a.Protect(pattern, a.RequireActiveOrgPermission(key)(a.orgScopeHandler(next)))
}
