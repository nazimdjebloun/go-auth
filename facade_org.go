package goauth

import (
	"net/http"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/httperr"
	"github.com/nazimdjebloun/go-auth/middleware"
)

// OrgScope is the authenticated and authorized tenant identity for an
// application handler. It is constructed only after the session, membership,
// and role or permission checks have succeeded. It is a snapshot for one
// operation, not a durable authorization decision. Role is informational when
// an application uses granular permissions; business services must check the
// current action and must not trust copied role/grant snapshots.
//
// Pass the complete scope into tenant-owned repository methods and include
// OrgID in every query. go-auth cannot add an organization predicate to SQL
// issued by the consuming application.
type OrgScope struct {
	OrgID     string         `json:"-"`
	UserID    string         `json:"-"`
	SessionID string         `json:"-"`
	Role      domain.OrgRole `json:"-"`
}

// Actor returns user/session attribution for a subsequent live app check.
// Projecting a scope does not authenticate it or extend its lifetime.
func (s OrgScope) Actor() api.Actor {
	return api.Actor{UserID: s.UserID, SessionID: s.SessionID}
}

// PermissionActor preserves the selected tenant and session for a subsequent
// live organization permission check, such as Auth.AuthorizeOrg.
func (s OrgScope) PermissionActor() api.OrgPermissionActor {
	return s.Actor().ForOrg(s.OrgID)
}

// OrgHandlerFunc handles a request after go-auth has resolved its OrgScope.
// HandleOrg and ProtectOrg adapt it to http.Handler.
type OrgHandlerFunc func(http.ResponseWriter, *http.Request, OrgScope)

// orgScopeHandler is the final, fail-closed adapter in the scoped middleware
// chain. The preceding middleware owns each value checked here; an incomplete
// scope therefore indicates a wiring invariant failure, never input the
// application handler should be asked to interpret.
func (a *Auth) orgScopeHandler(next OrgHandlerFunc) http.Handler {
	if next == nil {
		panic("goauth: nil OrgHandlerFunc")
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		session := middleware.GetSessionFromContext(r.Context())
		actor, ok := middleware.ActorFromContext(r.Context())
		orgID := middleware.GetOrgID(r.Context())
		role := middleware.GetOrgRole(r.Context())
		if !ok || orgID == "" || !role.IsValid() {
			if a.cfg.logger != nil {
				a.cfg.logger.Error("goauth: incomplete organization scope after authorization",
					"has_user", user != nil,
					"has_session", session != nil,
					"has_org_id", orgID != "",
					"valid_role", role.IsValid(),
				)
			}
			httperr.Write(w, http.StatusInternalServerError, domain.ErrInternal.Code, domain.ErrInternal.Message, a.cfg.logger)
			return
		}

		next(w, r, OrgScope{
			OrgID:     orgID,
			UserID:    actor.UserID,
			SessionID: actor.SessionID,
			Role:      role,
		})
	})
}
