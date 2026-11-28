// Package middleware reads the authenticated request inside your handlers. To
// protect routes, use the Auth methods instead: Protect, Handle and HandleFunc
// with guards on any router, ProtectOrg and HandleOrg for tenant routes, and
// RequireAuth, RequireCSRF, RateLimit and CORS for your own stack.
//
// Actor is the accessor to use: it returns the api.Actor that go-auth's
// services take. User and Session return the authenticated records for a
// handler that needs one of their fields, and OrgID and OrgRole return the
// tenant an org guard resolved. These accessors read what preceding go-auth
// middleware established; they do not authenticate or authorize anything, and
// missing values return the zero value.
//
// To test a handler that reads these accessors without a database, build the
// request context with the middlewaretest package.
package middleware

import (
	"context"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
)

// CSRFHeaderName is the header that carries the CSRF token on browser
// mutations, and that a response uses to hand back a rotated token.
const CSRFHeaderName = httpmw.CSRFHeaderName

// Actor projects the identity established by authentication into the
// transport-neutral actor that services take. Call it in a handler behind
// Protect, Handle or RequireAuth. Missing, empty or mismatched user/session
// identity returns the zero actor and false. Services check current access
// on every operation, so an actor retained from an earlier request is not
// continuing authority.
func Actor(ctx context.Context) (api.Actor, bool) { return httpmw.Actor(ctx) }

// User returns the authenticated user record, or nil.
func User(ctx context.Context) *domain.User { return httpmw.User(ctx) }

// Session returns the authenticated session record, or nil.
func Session(ctx context.Context) *domain.Session { return httpmw.Session(ctx) }

// OrgID returns the organization an org guard resolved, or "".
func OrgID(ctx context.Context) string { return httpmw.OrgID(ctx) }

// OrgRole returns the caller's role in the organization an org guard
// resolved, or "".
func OrgRole(ctx context.Context) domain.OrgRole { return httpmw.OrgRole(ctx) }

// CSRFTokenFromContext returns the request's validated or newly issued CSRF
// token, or "".
func CSRFTokenFromContext(ctx context.Context) string { return httpmw.CSRFTokenFromContext(ctx) }
