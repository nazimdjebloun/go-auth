package handler

import (
	"context"
	"net/http"
	"strconv"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/sessioncontext"
	"github.com/nazimdjebloun/go-auth/middleware"
)

// GetInviteInfo returns public invitation details.
func (h *Handler) GetInviteInfo(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		h.writeError(w, domain.NewError("missing_token", "Token is required"))
		return
	}

	invite, err := h.services.Invite.GetInviteByToken(r.Context(), token)
	if err != nil {
		h.writeError(w, err)
		return
	}

	h.writeJSON(w, http.StatusOK, map[string]string{"email": invite.Email})
}

// InviteRegister registers a user from an invitation.
func (h *Handler) InviteRegister(w http.ResponseWriter, r *http.Request) {
	if sessioncontext.Current(r.Context()) == sessioncontext.Admin {
		h.writeError(w, domain.ErrInvalidSessionContext)
		return
	}
	var body struct {
		Code            string `json:"code"`
		Name            string `json:"name"`
		Password        string `json:"password"`
		ConfirmPassword string `json:"confirmPassword"`
	}
	if !h.decodeJSON(w, r, &body) {
		return
	}

	result, err := h.services.Invite.CompleteInviteRegistration(r.Context(), api.CompleteInviteRegistrationInput{
		Code:            body.Code,
		Name:            body.Name,
		Password:        body.Password,
		ConfirmPassword: body.ConfirmPassword,
		IP:              h.ip(r),
		UserAgent:       r.UserAgent(),
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	if result.RequiresTwoFactor {
		h.writeTwoFactorChallenge(w, r, http.StatusCreated, result.User, result.CodeSent, result.TwoFactorChallenge, result.TwoFactorExpiresAt, result.BindingToken())
		return
	}

	if !h.issueSessionCookies(w, r, result.Session, result.SessionToken, result.RefreshToken) {
		return
	}
	h.writeJSON(w, http.StatusCreated, api.AuthenticationResponse{Step: api.StepAuthenticated, User: result.User, Session: result.Session})
}

// CreateInvite creates an account invitation.
func (h *Handler) CreateInvite(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUserFromContext(r.Context())
	if user == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}

	var body struct {
		Email string `json:"email"`
	}
	if !h.decodeJSON(w, r, &body) {
		return
	}

	result, err := h.services.Invite.CreateInvite(r.Context(), api.CreateInviteInput{
		Email:   body.Email,
		AdminID: user.ID, ActorSessionID: actorSessionID(r),
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusCreated, result)
}

// ListInvites returns invitations matching the request filters.
func (h *Handler) ListInvites(w http.ResponseWriter, r *http.Request) {
	actor := middleware.GetUserFromContext(r.Context())
	if actor == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 20
	} else if limit > 100 {
		limit = 100
	}

	orderBy, orderDirection, err := parseInviteSort(r.URL.Query())
	if err != nil {
		h.writeError(w, err)
		return
	}

	invites, err := h.services.Invite.ListInvites(r.Context(), api.ListInvitesInput{
		ActorID: actor.ID, ActorSessionID: actorSessionID(r),
		Offset:         offset,
		Limit:          limit,
		Search:         r.URL.Query().Get("search"),
		Status:         r.URL.Query().Get("status"),
		OrderBy:        orderBy,
		OrderDirection: orderDirection,
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"invites": invites})
}

// CountInvites — GET /admin/invites/count
func (h *Handler) CountInvites(w http.ResponseWriter, r *http.Request) {
	actor := middleware.GetUserFromContext(r.Context())
	if actor == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}
	n, err := h.services.Invite.CountInvites(r.Context(), api.ListInvitesInput{
		ActorID: actor.ID, ActorSessionID: actorSessionID(r),
		Search: r.URL.Query().Get("search"),
		Status: r.URL.Query().Get("status"),
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"count": n})
}

// HardDeleteInvite permanently deletes an invitation.
func (h *Handler) HardDeleteInvite(w http.ResponseWriter, r *http.Request) {
	actor := middleware.GetUserFromContext(r.Context())
	if actor == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}
	inviteID := r.PathValue("inviteID")
	if err := h.services.Invite.HardDeleteInvite(r.Context(), api.HardDeleteInviteInput{
		InviteID: inviteID,
		ActorID:  actor.ID, ActorSessionID: actorSessionID(r),
	}); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]string{"message": "Invite deleted"})
}

// RevokeInvite revokes an invitation.
func (h *Handler) RevokeInvite(w http.ResponseWriter, r *http.Request) {
	actor := middleware.GetUserFromContext(r.Context())
	if actor == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}
	inviteID := r.PathValue("inviteID")
	if err := h.services.Invite.RevokeInvite(r.Context(), api.RevokeInviteInput{
		InviteID: inviteID,
		ActorID:  actor.ID, ActorSessionID: actorSessionID(r),
	}); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]string{"message": "Invite revoked"})
}

// ResendInvite sends an invitation again.
func (h *Handler) ResendInvite(w http.ResponseWriter, r *http.Request) {
	actor := middleware.GetUserFromContext(r.Context())
	if actor == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}
	inviteID := r.PathValue("inviteID")
	if err := h.services.Invite.ResendInviteEmail(r.Context(), api.ResendInviteEmailInput{
		InviteID: inviteID,
		ActorID:  actor.ID, ActorSessionID: actorSessionID(r),
	}); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]string{"message": "Invite resent"})
}

// bulkInviteIDsBody is the shared request body for the ID-keyed bulk invite
// endpoints.
type bulkInviteIDsBody struct {
	InviteIDs []string `json:"inviteIds"`
}

// BulkSendInvites sends invitations to multiple email addresses.
func (h *Handler) BulkSendInvites(w http.ResponseWriter, r *http.Request) {
	actor := middleware.GetUserFromContext(r.Context())
	if actor == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}
	var body struct {
		Emails []string `json:"emails"`
	}
	if !h.decodeJSON(w, r, &body) {
		return
	}
	result, err := h.services.Invite.BulkSendInvites(r.Context(), api.BulkSendInvitesInput{
		Emails: body.Emails, ActorID: actor.ID, ActorSessionID: actorSessionID(r),
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

// BulkResendInvites resends multiple invitations.
func (h *Handler) BulkResendInvites(w http.ResponseWriter, r *http.Request) {
	h.bulkInviteAction(w, r, h.services.Invite.BulkResendInvites)
}

// BulkRevokeInvites revokes multiple invitations.
func (h *Handler) BulkRevokeInvites(w http.ResponseWriter, r *http.Request) {
	h.bulkInviteAction(w, r, h.services.Invite.BulkRevokeInvites)
}

// BulkDeleteInvites deletes multiple invitations.
func (h *Handler) BulkDeleteInvites(w http.ResponseWriter, r *http.Request) {
	h.bulkInviteAction(w, r, h.services.Invite.BulkDeleteInvites)
}

// bulkInviteAction is the shared decode/authenticate/dispatch for the
// ID-keyed bulk invite endpoints, which differ only in the service call.
func (h *Handler) bulkInviteAction(
	w http.ResponseWriter,
	r *http.Request,
	run func(context.Context, api.BulkInviteIDsInput) (*api.BulkInviteResult, error),
) {
	actor := middleware.GetUserFromContext(r.Context())
	if actor == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}
	var body bulkInviteIDsBody
	if !h.decodeJSON(w, r, &body) {
		return
	}
	result, err := run(r.Context(), api.BulkInviteIDsInput{
		InviteIDs: body.InviteIDs, ActorID: actor.ID, ActorSessionID: actorSessionID(r),
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}
