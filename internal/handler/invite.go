package handler

import (
	"cmp"
	"context"
	"net/http"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/httpapi"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
	"github.com/nazimdjebloun/go-auth/internal/sessioncontext"
)

// LookupInvite returns who an invitation was issued to. The code arrives in
// the body, as in InviteRegister: a query string would put it in access logs,
// proxy logs and browser history.
func (h *Handler) LookupInvite(w http.ResponseWriter, r *http.Request) {
	var body httpapi.LookupInviteRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}
	if body.Code == "" {
		h.writeError(w, domain.ErrCodeRequired.WithMessage("Invite code is required"))
		return
	}

	invite, err := h.services.Invite.GetInviteByToken(r.Context(), body.Code)
	if err != nil {
		h.writeError(w, err)
		return
	}

	h.writeJSON(w, http.StatusOK, httpapi.InviteLookupResponse{Email: invite.Email})
}

// InviteRegister registers a user from an invitation.
func (h *Handler) InviteRegister(w http.ResponseWriter, r *http.Request) {
	if sessioncontext.Current(r.Context()) == sessioncontext.Admin {
		h.writeError(w, domain.ErrInvalidSessionContext)
		return
	}
	var body httpapi.RegisterWithInviteRequest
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
	h.writeJSON(w, http.StatusCreated, httpapi.AuthenticationResponse{Step: api.StepAuthenticated, User: result.User, Session: result.Session})
}

// CreateInvite creates an account invitation.
func (h *Handler) CreateInvite(w http.ResponseWriter, r *http.Request) {
	user := httpmw.User(r.Context())
	if user == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}

	var body httpapi.CreateInviteRequest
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
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.ListInvitesQuery
	offset, limit, ok := h.pagedQuery(w, r, &query, &query.Page)
	if !ok {
		return
	}

	invites, err := h.services.Invite.ListInvites(r.Context(), api.ListInvitesInput{
		ActorID: actor.ID, ActorSessionID: actorSessionID(r),
		Offset:         offset,
		Limit:          limit,
		Search:         query.Search,
		Status:         string(query.Status),
		OrderBy:        cmp.Or(query.OrderBy, api.InviteSortCreatedAt),
		OrderDirection: cmp.Or(query.OrderDirection, api.SortDescending),
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.InviteListResponse{Invites: invites, Limit: appliedLimit(offset, limit), Offset: offset})
}

// CountInvites — GET /admin/invites/count
func (h *Handler) CountInvites(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.CountInvitesQuery
	if !h.decodeQueryOrFail(w, r, &query) {
		return
	}
	n, err := h.services.Invite.CountInvites(r.Context(), api.ListInvitesInput{
		ActorID: actor.ID, ActorSessionID: actorSessionID(r),
		Search: query.Search,
		Status: string(query.Status),
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.CountResponse{Count: n})
}

// HardDeleteInvite permanently deletes an invitation.
func (h *Handler) HardDeleteInvite(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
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
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Invite deleted"})
}

// RevokeInvite revokes an invitation.
func (h *Handler) RevokeInvite(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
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
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Invite revoked"})
}

// ResendInvite sends an invitation again.
func (h *Handler) ResendInvite(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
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
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Invite resent"})
}

// BulkSendInvites sends invitations to multiple email addresses.
func (h *Handler) BulkSendInvites(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var body httpapi.BulkSendInvitesRequest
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
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var body httpapi.BulkInviteIDsRequest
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
