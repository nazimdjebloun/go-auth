package handler

import (
	"net/http"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/middleware"
)

// VerifyTwoFactor completes any of the four gated flows above (Login,
// AdminLogin, Register, InviteRegister) — it doesn't need to know which one
// started the challenge.
func (h *Handler) VerifyTwoFactor(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChallengeID string `json:"challengeId"`
		Code        string `json:"code"`
	}
	if !h.decodeJSON(w, r, &body) {
		return
	}

	result, err := h.services.TwoFactor.Verify(
		r.Context(), api.TwoFactorVerifyInput{
			ChallengeID:  body.ChallengeID,
			BindingToken: h.twoFactorBindingCookieValue(r),
			Code:         body.Code,
			IP:           h.ip(r),
			UserAgent:    r.UserAgent(),
		},
	)
	if err != nil {
		h.writeError(w, err)
		return
	}

	if !h.issueSessionCookies(w, r, result.Session, result.SessionToken, result.RefreshToken) {
		return
	}
	h.clearTwoFactorBindingCookie(w, r)
	h.writeJSON(w, http.StatusOK, api.AuthenticationResponse{Step: api.StepAuthenticated, User: result.User, Session: result.Session})
}

// ResendTwoFactor refreshes the code on the caller's existing challenge. An
// unknown or binding-mismatched challenge gets the same generic 200 message
// as a real send — see TwoFactorService.Resend — so this handler doesn't
// special-case that path, it just forwards whatever error/status the service
// returns.
func (h *Handler) ResendTwoFactor(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChallengeID string `json:"challengeId"`
	}
	if !h.decodeJSON(w, r, &body) {
		return
	}

	result, err := h.services.TwoFactor.Resend(r.Context(), api.TwoFactorResendInput{
		ChallengeID:  body.ChallengeID,
		BindingToken: h.twoFactorBindingCookieValue(r),
	})
	if err != nil {
		h.writeError(w, err)
		return
	}

	h.setTwoFactorBindingCookie(w, r, result.BindingToken)
	h.writeJSON(w, http.StatusOK, map[string]any{
		"step":        api.StepTwoFactor,
		"codeSent":    result.Sent,
		"expiresAt":   result.ExpiresAt,
		"challengeId": result.ID,
		"message":     "A new code has been sent",
	})
}

// Enable2FA turns on per-user 2FA for the authenticated caller.
// keepOtherSessions defaults to false (omitted = revoke) — see
// TwoFactorService.Enable for why the zero value has to be the safe one.
func (h *Handler) Enable2FA(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUserFromContext(r.Context())
	if user == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}
	currentSession := middleware.GetSessionFromContext(r.Context())

	var body struct {
		ChallengeID       string `json:"challengeId"`
		Code              string `json:"code"`
		Password          string `json:"password"`
		KeepOtherSessions bool   `json:"keepOtherSessions"`
	}
	if !h.decodeJSON(w, r, &body) {
		return
	}
	callerSessionID := ""
	if currentSession != nil {
		callerSessionID = currentSession.ID
	}

	if err := h.services.TwoFactor.Enable(r.Context(), api.TwoFactorEnableInput{
		ChallengeID: body.ChallengeID, Code: body.Code,
		UserID:            user.ID,
		Password:          body.Password,
		KeepOtherSessions: body.KeepOtherSessions,
		CallerSessionID:   callerSessionID,
	}); err != nil {
		h.writeError(w, err)
		return
	}
	if !h.rotateCSRF(w, r) {
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]string{"message": "Two-factor authentication enabled"})
}

// Disable2FA turns off per-user 2FA for the authenticated caller. No session
// revocation here — see TwoFactorService.Disable.
func (h *Handler) Disable2FA(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUserFromContext(r.Context())
	if user == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}

	var body struct {
		ChallengeID string `json:"challengeId"`
		Code        string `json:"code"`
		Password    string `json:"password"`
	}
	if !h.decodeJSON(w, r, &body) {
		return
	}

	sessionID := ""
	if session := middleware.GetSessionFromContext(r.Context()); session != nil {
		sessionID = session.ID
	}
	if err := h.services.TwoFactor.Disable(r.Context(), api.TwoFactorDisableInput{
		ChallengeID: body.ChallengeID, Code: body.Code, CallerSessionID: sessionID,
		UserID:   user.ID,
		Password: body.Password,
	}); err != nil {
		h.writeError(w, err)
		return
	}
	if !h.rotateCSRF(w, r) {
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]string{"message": "Two-factor authentication disabled"})
}

// RequestTwoFactorSettingsChallenge starts email confirmation for an optional preference change.
func (h *Handler) RequestTwoFactorSettingsChallenge(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUserFromContext(r.Context())
	session := middleware.GetSessionFromContext(r.Context())
	if user == nil || session == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Authentication required"})
		return
	}
	var body struct {
		Action api.TwoFactorAction `json:"action"`
	}
	if !h.decodeJSON(w, r, &body) {
		return
	}
	result, err := h.services.TwoFactor.RequestSettingsChallenge(r.Context(), api.TwoFactorSettingsChallengeInput{UserID: user.ID, CallerSessionID: session.ID, Action: body.Action})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"challengeId": result.ID, "codeSent": result.Sent, "expiresAt": result.ExpiresAt})
}
