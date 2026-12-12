package handler

import (
	"net/http"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/httpapi"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
)

// ForgotPassword starts a password reset.
func (h *Handler) ForgotPassword(w http.ResponseWriter, r *http.Request) {
	var body httpapi.ForgotPasswordRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}

	if err := h.services.Password.ForgotPassword(r.Context(), api.ForgotPasswordInput{Email: body.Email}); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "If an account exists with this email, a reset link will be sent."})
}

// ResetPassword completes a password reset.
func (h *Handler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	var body httpapi.ResetPasswordRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}

	if err := h.services.Password.ResetPassword(r.Context(), api.ResetPasswordInput{
		Code:        body.Code,
		NewPassword: body.NewPassword,
	}); err != nil {
		h.writeError(w, err)
		return
	}
	if err := httpmw.RotateCSRFToken(w, r, h.csrfTokenCfg); err != nil {
		h.log.Error("rotate CSRF token", "err", err)
		h.writeError(w, domain.ErrInternal)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Password reset successfully"})
}

// ChangePassword changes the authenticated user's password.
func (h *Handler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	user := httpmw.User(r.Context())
	if user == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	currentSession := httpmw.Session(r.Context())

	var body httpapi.ChangePasswordRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}

	input := api.ChangePasswordInput{
		UserID:      user.ID,
		OldPassword: body.OldPassword,
		NewPassword: body.NewPassword,
	}
	if currentSession != nil {
		input.ExceptSessionID = currentSession.ID
	}

	if err := h.services.Password.ChangePassword(r.Context(), input); err != nil {
		h.writeError(w, err)
		return
	}
	if err := httpmw.RotateCSRFToken(w, r, h.csrfTokenCfg); err != nil {
		h.log.Error("rotate CSRF token", "err", err)
		h.writeError(w, domain.ErrInternal)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Password changed successfully"})
}

// SetPasswordRequest starts password setup for the authenticated user.
func (h *Handler) SetPasswordRequest(w http.ResponseWriter, r *http.Request) {
	user := httpmw.User(r.Context())
	if user == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}

	if err := h.services.Password.RequestSetPassword(r.Context(), user.ID); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "If the email exists, a set password link has been sent."})
}

// SetPasswordConfirm completes password setup.
func (h *Handler) SetPasswordConfirm(w http.ResponseWriter, r *http.Request) {
	var body httpapi.ConfirmSetPasswordRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}

	if err := h.services.Password.ConfirmSetPassword(r.Context(), api.ConfirmSetPasswordInput{
		UserID:      body.UserID,
		Code:        body.Code,
		NewPassword: body.NewPassword,
	}); err != nil {
		h.writeError(w, err)
		return
	}
	if err := httpmw.RotateCSRFToken(w, r, h.csrfTokenCfg); err != nil {
		h.log.Error("rotate CSRF token", "err", err)
		h.writeError(w, domain.ErrInternal)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Password set successfully"})
}

// DeleteAccount deletes the authenticated user's account with a password.
func (h *Handler) DeleteAccount(w http.ResponseWriter, r *http.Request) {
	user := httpmw.User(r.Context())
	if user == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}

	var body httpapi.DeleteAccountRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}

	if err := h.services.Auth.DeleteAccount(r.Context(), api.DeleteAccountInput{
		UserID:   user.ID,
		Password: body.Password,
	}); err != nil {
		h.writeError(w, err)
		return
	}
	if !h.clearSessionCookies(w, r) {
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Account deleted successfully"})
}

// RequestDeleteAccount starts email confirmation for account deletion.
func (h *Handler) RequestDeleteAccount(w http.ResponseWriter, r *http.Request) {
	user := httpmw.User(r.Context())
	if user == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}

	if err := h.services.Auth.RequestDeleteAccount(r.Context(), user.ID); err != nil {
		h.writeError(w, err)
		return
	}

	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Deletion code sent to your email"})
}

// ConfirmDeleteAccount completes account deletion.
func (h *Handler) ConfirmDeleteAccount(w http.ResponseWriter, r *http.Request) {
	user := httpmw.User(r.Context())
	if user == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}

	var body httpapi.ConfirmDeleteAccountRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}

	// User ID always comes from the authenticated session — never from the body.
	if err := h.services.Auth.ConfirmDeleteAccount(r.Context(), api.ConfirmDeleteAccountInput{
		UserID: user.ID,
		Code:   body.Code,
	}); err != nil {
		h.writeError(w, err)
		return
	}

	if !h.clearSessionCookies(w, r) {
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Account deleted successfully"})
}
