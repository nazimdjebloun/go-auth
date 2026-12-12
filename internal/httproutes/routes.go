// Package httproutes assembles the built-in HTTP handlers with their route-specific middleware.
package httproutes

import (
	"net/http"

	"github.com/nazimdjebloun/go-auth/internal/handler"
)

// Entry pairs a canonical route pattern with its fully wrapped handler.
type Entry struct {
	Pattern string
	Handler http.Handler
}

// Features selects the route groups enabled by the validated configuration.
type Features struct {
	EmailChange             bool
	OrgPermissions          bool
	OrgPermissionManagement bool
	AppPermissions          bool
	AppPermissionManagement bool
	EmailRegistration       bool
	Invite                  bool
	OAuth                   bool
	Organizations           bool
}

// Middleware contains the wrappers Build applies to the built-in routes.
// AppOperation and OrgOperation check one permission key; without them, app
// operations require an administrator and organization operations the
// permission's fallback role.
type Middleware struct {
	AuthPending                                   func(http.Handler) http.Handler
	OrgOperation                                  func(string) func(http.Handler) http.Handler
	AppOperation                                  func(string) func(http.Handler) http.Handler
	CORS, RateLimit, CSRFToken, CSRF, Auth, Admin func(http.Handler) http.Handler
	OrgMember, OrgAdmin, OrgOwner                 func(http.Handler) http.Handler
}

// Build constructs the route registry used by Mount and Handler: every route
// of an enabled feature, with the middleware its description calls for.
func Build(features Features, h *handler.Handler, oauthHandlers *handler.OAuthHandlers, mw Middleware) []Entry {
	entries := make([]Entry, 0, len(table))
	for _, route := range table {
		if features.enabled(route.Feature) {
			entries = append(entries, Entry{route.Pattern, route.chain(features, h, oauthHandlers, mw)})
		}
	}
	return entries
}

// chain wraps the route's handler, innermost first: permission, credential,
// CSRF, rate limit, then CORS outermost so a preflight exits before rate
// limiting or authentication.
func (r Route) chain(features Features, h *handler.Handler, oauthHandlers *handler.OAuthHandlers, mw Middleware) http.Handler {
	var next http.Handler
	if r.oauth != nil {
		next = boundOAuth{oauthHandlers, r.oauth}
	} else {
		next = bound{h, r.handle}
	}

	switch r.Permission.Scope {
	case AppScope:
		switch {
		case r.Permission.Key == "":
			next = mw.Admin(next)
		case mw.AppOperation != nil:
			next = mw.AppOperation(r.Permission.Key)(next)
		default:
			next = mw.Admin(next)
		}
	case OrgScope:
		if r.Permission.Key != "" {
			if features.OrgPermissions && mw.OrgOperation != nil {
				next = mw.OrgOperation(r.Permission.Key)(next)
			} else {
				next = r.Permission.Fallback.middleware(mw)(next)
			}
		}
		next = mw.OrgMember(next)
	}

	pending := mw.AuthPending
	if pending == nil {
		pending = mw.Auth
	}
	switch r.Auth {
	case AuthSession:
		next = mw.Auth(next)
	case AuthPending:
		next = pending(next)
	case AuthOptional:
		next = r.optional(h, pending(next))
	}

	if r.CSRFChecked() {
		next = mw.CSRF(next)
	}
	if r.CSRFChecked() || r.IssuesCSRFToken {
		next = mw.CSRFToken(next)
	}
	if r.RateLimited() {
		next = mw.RateLimit(next)
	}
	return mw.CORS(next)
}

func (role OrgRole) middleware(mw Middleware) func(http.Handler) http.Handler {
	switch role {
	case OrgOwner:
		return mw.OrgOwner
	case OrgAdmin:
		return mw.OrgAdmin
	}
	return mw.OrgMember
}

// bound serves a handler method on the handler set Build was given.
type bound struct {
	h  *handler.Handler
	fn func(*handler.Handler, http.ResponseWriter, *http.Request)
}

func (b bound) ServeHTTP(w http.ResponseWriter, r *http.Request) { b.fn(b.h, w, r) }

type boundOAuth struct {
	h  *handler.OAuthHandlers
	fn func(*handler.OAuthHandlers, http.ResponseWriter, *http.Request)
}

func (b boundOAuth) ServeHTTP(w http.ResponseWriter, r *http.Request) { b.fn(b.h, w, r) }
