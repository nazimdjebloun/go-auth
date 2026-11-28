// Package middlewaretest builds request contexts for unit-testing handlers
// that read the middleware accessors, without a database, a session cookie or
// a running Auth.
//
// It is for tests only. The contexts it builds prove nothing: go-auth's own
// middleware ignores them and authenticates every request itself, but your
// handlers trust whatever middleware.Actor, User and Session return. Never
// call it from production code, and never with identity taken from a request.
package middlewaretest

import (
	"context"

	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
)

// WithIdentity returns ctx carrying user and session as authentication would
// have placed them, so middleware.User and middleware.Session return them and
// middleware.Actor returns their IDs. Actor reports false unless both are
// non-nil, have IDs, and session.UserID equals user.ID.
func WithIdentity(ctx context.Context, user *domain.User, session *domain.Session) context.Context {
	return httpmw.ContextWithSession(httpmw.ContextWithUser(ctx, user), session)
}

// WithOrg returns ctx carrying the tenant an org guard would have resolved,
// so middleware.OrgID and middleware.OrgRole return orgID and role.
func WithOrg(ctx context.Context, orgID string, role domain.OrgRole) context.Context {
	return httpmw.ContextWithOrg(ctx, orgID, role)
}
