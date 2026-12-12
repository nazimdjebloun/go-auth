package handler

import (
	"cmp"
	"net/http"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/httpapi"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
)

// ListUsers returns users matching the request filters.
func (h *Handler) ListUsers(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.ListUsersQuery
	offset, limit, ok := h.pagedQuery(w, r, &query, &query.Page)
	if !ok {
		return
	}
	input := listUsersInput(actor.ID, r, query.UserFilter)
	input.OrderBy = cmp.Or(query.OrderBy, api.UserSortCreatedAt)
	input.OrderDirection = cmp.Or(query.OrderDirection, api.SortDescending)
	input.Offset, input.Limit = offset, limit
	result, err := h.services.Admin.ListUsers(r.Context(), input)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

// CountUsers — GET /admin/users/count
func (h *Handler) CountUsers(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.CountUsersQuery
	if !h.decodeQueryOrFail(w, r, &query) {
		return
	}
	n, err := h.services.Admin.CountUsers(r.Context(), listUsersInput(actor.ID, r, query.UserFilter))
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.CountResponse{Count: n})
}

func listUsersInput(actorID string, r *http.Request, filter httpapi.UserFilter) api.AdminListUsersInput {
	return api.AdminListUsersInput{
		ActorID: actorID, ActorSessionID: actorSessionID(r),
		AppRoleID:        optional(filter.AppRoleID),
		Email:            optional(filter.Email),
		Role:             optional(filter.Role),
		IsBanned:         filter.IsBanned,
		IsVerified:       filter.IsVerified,
		TwoFactorEnabled: filter.TwoFactorEnabled,
		NeverLoggedIn:    optional(filter.NeverLoggedIn),
		LastLoginBefore:  filter.LastLoginBefore,
		Search:           optional(filter.Search),
	}
}

// BanUser bans a user.
func (h *Handler) BanUser(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	userID := r.PathValue("userID")
	if err := h.services.Admin.BanUser(r.Context(), api.BanUserInput{UserID: userID, ActorID: actor.ID, ActorSessionID: actorSessionID(r)}); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "User banned successfully"})
}

// UnbanUser unbans a user.
func (h *Handler) UnbanUser(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	userID := r.PathValue("userID")
	if err := h.services.Admin.UnbanUser(r.Context(), api.UnbanUserInput{UserID: userID, ActorID: actor.ID, ActorSessionID: actorSessionID(r)}); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "User unbanned successfully"})
}

// UpdateUserRole changes a user's role.
func (h *Handler) UpdateUserRole(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	userID := r.PathValue("userID")
	var body httpapi.UpdateUserRoleRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}
	if err := h.services.Admin.UpdateUserRole(r.Context(), api.UpdateUserRoleInput{UserID: userID, Role: string(body.Role), AppRoleID: body.AppRoleID, ExpectedRoleRevision: body.ExpectedRoleRevision, ExpectedAssignmentRevision: body.ExpectedAssignmentRevision, ActorID: actor.ID, ActorSessionID: actorSessionID(r)}); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Role updated"})
}

// DeleteUser deletes a user.
func (h *Handler) DeleteUser(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	userID := r.PathValue("userID")
	if err := h.services.Admin.DeleteUser(r.Context(), api.DeleteUserInput{UserID: userID, ActorID: actor.ID, ActorSessionID: actorSessionID(r)}); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "User deleted successfully"})
}

// RevokeUserSessions revokes every session for a user.
func (h *Handler) RevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	userID := r.PathValue("userID")
	if err := h.services.Admin.RevokeUserSessions(r.Context(), api.AdminRevokeUserSessionsInput{UserID: userID, ActorID: actor.ID, ActorSessionID: actorSessionID(r)}); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Sessions revoked"})
}

// AdminCreateUser creates a user as an administrator.
func (h *Handler) AdminCreateUser(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var body httpapi.CreateUserRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}

	result, err := h.services.Admin.CreateUser(r.Context(), api.CreateUserInput{
		ActorID: actor.ID, ActorSessionID: actorSessionID(r),
		Email:                body.Email,
		Password:             body.Password,
		Name:                 body.Name,
		Role:                 string(body.Role),
		AppRoleID:            body.AppRoleID,
		ExpectedRoleRevision: body.ExpectedRoleRevision,
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusCreated, result)
}

// AdminListUserSessions returns a user's sessions to an administrator.
func (h *Handler) AdminListUserSessions(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	userID := r.PathValue("userID")
	var query httpapi.ListSessionsQuery
	offset, limit, ok := h.pagedQuery(w, r, &query, &query.Page)
	if !ok {
		return
	}

	sessions, total, aerr := h.services.Admin.ListUserSessions(r.Context(), api.AdminListUserSessionsInput{
		ActorID: actor.ID, ActorSessionID: actorSessionID(r),
		UserID: userID,
		Offset: offset,
		Limit:  limit,
	})
	if aerr != nil {
		h.writeError(w, aerr)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.SessionListResponse{Sessions: sessions, Total: total, Limit: appliedLimit(offset, limit), Offset: offset})
}

// GetUserDetail returns one user's administrative details.
func (h *Handler) GetUserDetail(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	userID := r.PathValue("userID")

	detail, aerr := h.services.Admin.GetUserDetail(r.Context(), api.GetUserDetailInput{UserID: userID, ActorID: actor.ID, ActorSessionID: actorSessionID(r)})
	if aerr != nil {
		h.writeError(w, aerr)
		return
	}
	h.writeJSON(w, http.StatusOK, detail)
}

// AdminRevokeUserSession revokes one user session as an administrator.
func (h *Handler) AdminRevokeUserSession(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	userID := r.PathValue("userID")
	sessionID := r.PathValue("sessionID")

	if aerr := h.services.Admin.RevokeUserSession(r.Context(), api.AdminRevokeUserSessionInput{UserID: userID, SessionID: sessionID, ActorID: actor.ID, ActorSessionID: actorSessionID(r)}); aerr != nil {
		h.writeError(w, aerr)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Session revoked"})
}
