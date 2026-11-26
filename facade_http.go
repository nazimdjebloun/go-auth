package goauth

import (
	"net/http"

	"github.com/nazimdjebloun/go-auth/middleware"
)

// RequireAuth protects a consumer route with the same session validation
// (including transparent refresh) that the built-in auth routes use. On
// success the user and session are placed in the request context — read
// them with middleware.GetUserFromContext and middleware.GetSessionFromContext.
// Repeated wrapping by the same Auth instance reuses authentication within the
// request while the credentials, selected context and identity are unchanged.
// CORS, CSRF and rate limiting are supplied by Protect, not RequireAuth.
// On service-only instances, HTTP middleware rejects with 503 http_disabled.
func (a *Auth) RequireAuth(next http.Handler) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTP()
	}
	return a.authMW(next)
}

// RequireAdmin applies the current admin role and second-factor requirements
// used by built-in /admin routes. Wrap with RequireAuth first so the user and
// session are available in the request context.
func (a *Auth) RequireAdmin(next http.Handler) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTP()
	}
	return a.adminMW(next)
}

// RateLimit applies the configured rate limiter to a consumer route. The
// routes mounted by Mount already have rate limiting baked in — this is for
// your own routes only.
func (a *Auth) RateLimit(next http.Handler) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTP()
	}
	return a.rateLimitMW(next)
}

// RateLimitWithPattern is RateLimit for a consumer route mounted on a router
// that doesn't populate http.Request.Pattern — chi, gorilla/mux, echo, and
// anything that isn't net/http's ServeMux.
//
// Counters are keyed on the route pattern, not the request path, so a route
// with a path parameter can't be turned into an unlimited supply of fresh
// counters. Where the pattern isn't discoverable, every such route shares one
// fallback counter per client; naming it here gives the route its own:
//
//	r.Post("/widgets/{id}/publish",
//	    auth.RateLimitWithPattern("POST /widgets/{id}/publish")(publish).ServeHTTP)
//
// The declaration must be a valid ServeMux pattern and match the request.
// In browser mode, invalid patterns panic at setup and mismatched requests get
// 404. Service-only instances return a 503 http_disabled handler.
// Use the same pattern in WithRateLimitRoute to select a custom rate.
func (a *Auth) RateLimitWithPattern(pattern string) func(http.Handler) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTPMiddleware
	}
	return middleware.RateLimitWithPattern(a.cfg.rateLimit, pattern)
}

// CORS applies the configured CORS middleware to a consumer route. Routes
// registered by Mount and Handle already include it and answer their own
// preflights; use CORS for routes registered another way, such as Protect on
// a third-party router. Wrapping more than once is harmless: Vary is added
// once and preflight exits at the outermost layer.
func (a *Auth) CORS(next http.Handler) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTP()
	}
	return a.corsMW(next)
}

// RequireCSRF applies mandatory signed double-submit and Origin/Referer
// verification to application routes. Mount already applies both to mutations.
func (a *Auth) RequireCSRF(next http.Handler) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTP()
	}
	var trusted []string
	if a.cfg.rateLimit != nil {
		trusted = a.cfg.rateLimit.TrustedIPs
	}
	origin := middleware.OriginCheck(a.cfg.browser.AllowedOrigins, false, trusted, a.cfg.logger)
	return middleware.BrowserSession(a.cfg.logger, false)(origin(middleware.CSRFToken(a.cfg.csrf)(next)))
}

// SetSessionCookies issues session/refresh cookies and a session-bound CSRF
// token together. Supply the stable ID returned alongside the raw credentials.
// Service-only instances return ErrHTTPDisabled without writing response headers.
func (a *Auth) SetSessionCookies(w http.ResponseWriter, r *http.Request, sessionID, sessionToken, refreshToken string) error {
	if !a.cfg.browserEnabled() {
		return ErrHTTPDisabled
	}
	return middleware.SetAuthenticationCookies(w, r, a.cookies, a.cfg.csrf, sessionID, sessionToken, refreshToken)
}

// ClearSessionCookies clears credentials and issues anonymous browser CSRF
// protection. Revoke the session through the service before calling this.
func (a *Auth) ClearSessionCookies(w http.ResponseWriter, r *http.Request) error {
	if !a.cfg.browserEnabled() {
		return ErrHTTPDisabled
	}
	return middleware.ClearAuthenticationCookies(w, r, a.cookies, a.cfg.csrf)
}

// RotateCSRFToken replaces CSRF protection in the current request context.
// Session issuance and clearing already perform their own rotation.
func (a *Auth) RotateCSRFToken(w http.ResponseWriter, r *http.Request) error {
	if !a.cfg.browserEnabled() {
		return ErrHTTPDisabled
	}
	return middleware.RotateCSRFToken(w, r, a.cfg.csrf)
}
