package handler

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/service"
	"github.com/nazimdjebloun/go-auth/middleware"
)

// RefreshToken rotates the current session tokens.
// POST /auth/refresh
func (h *Handler) RefreshToken(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(h.cookies.ForRequest(r).RefreshName)
	if err != nil || cookie.Value == "" {
		h.writeError(w, domain.NewError("invalid_refresh", "No refresh token provided"))
		return
	}

	cookies := h.cookies.ForRequest(r)
	var session *domain.Session
	var user *domain.User
	refreshResult, err := h.services.Session.RefreshSession(r.Context(), cookie.Value)
	raced := errors.Is(err, domain.ErrTokenAlreadyRotated)
	if raced {
		// A concurrent refresh rotated this token inside the grace window and
		// its response carries the new cookies. Answer with that session and
		// leave cookies alone: clearing them could delete the winner's.
		session, user, err = h.services.Session.RotatedSession(r.Context(), cookie.Value)
	} else if err == nil {
		session = refreshResult.Session
		middleware.SetSessionCookie(w, cookies, refreshResult.SessionToken)
		middleware.SetRefreshCookieUntil(w, cookies, refreshResult.RefreshToken, session.RefreshExpiresAt)
	}
	if err != nil {
		// Clear credentials only when the token itself was rejected. A backend
		// failure says nothing about the cookies, and clients keep them on 500.
		// After a lost race the browser may already hold a sibling's new cookies.
		var authErr *domain.AuthError
		if !raced && errors.As(err, &authErr) && authErr.Code != domain.ErrInternal.Code {
			middleware.ClearSessionCookie(w, cookies)
			middleware.ClearRefreshCookie(w, cookies)
		}
		h.writeError(w, err)
		return
	}

	if h.services.RequireEmailVerification {
		if user == nil {
			_, user, err = h.services.Session.ValidateWithUser(r.Context(), refreshResult.SessionToken)
			if err != nil {
				h.writeError(w, err)
				return
			}
		}
		if user == nil {
			h.writeError(w, domain.ErrInvalidCredentials)
			return
		}
		if !user.IsVerified {
			h.writeJSON(w, http.StatusOK, map[string]any{"step": api.StepVerifyEmail, "email": user.Email})
			return
		}
	}
	// The session goes out verbatim, like every other endpoint that returns
	// one. The hand-built subset this replaces renamed lastActiveAt to
	// lastActive and omitted activeOrgId/activeOrgRole, so a client that
	// refreshed got a different shape than the one /auth/me had just handed
	// it. Every token hash on domain.Session is json:"-", and it is the
	// caller's own session either way.
	h.writeJSON(w, http.StatusOK, api.AuthenticationResponse{Step: api.StepAuthenticated, Session: session})
}

// ListSessions returns a page of the authenticated user's sessions.
func (h *Handler) ListSessions(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUserFromContext(r.Context())
	if user == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}
	currentSession := middleware.GetSessionFromContext(r.Context())

	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	page := service.NormalizeSessionPage(api.ListOwnSessionsInput{Offset: offset, Limit: limit})

	sessions, total, err := h.services.Session.List(r.Context(), api.ListSessionsInput{
		UserID: user.ID,
		Offset: page.Offset,
		Limit:  page.Limit,
	})
	if err != nil {
		h.log.Error("failed to list sessions", "err", err, "user_id", user.ID)
		h.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error", "message": "Internal server error"})
		return
	}
	currentSessionID := ""
	if currentSession != nil {
		currentSessionID = currentSession.ID
	}
	h.writeJSON(w, http.StatusOK, map[string]any{
		"sessions":         sessions,
		"total":            total,
		"limit":            page.Limit,
		"offset":           page.Offset,
		"currentSessionId": currentSessionID,
	})
}

// GetAllSessions responds with all active sessions for the authenticated user.
func (h *Handler) GetAllSessions(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUserFromContext(r.Context())
	if user == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}
	currentSession := middleware.GetSessionFromContext(r.Context())

	sessions, err := h.services.Session.ListAll(r.Context(), user.ID)
	if err != nil {
		h.log.Error("failed to list all sessions", "err", err, "user_id", user.ID)
		h.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error", "message": "Internal server error"})
		return
	}
	currentSessionID := ""
	if currentSession != nil {
		currentSessionID = currentSession.ID
	}
	h.writeJSON(w, http.StatusOK, map[string]any{
		"sessions":         sessions,
		"currentSessionId": currentSessionID,
	})
}

// RevokeSession revokes one session for the authenticated user.
func (h *Handler) RevokeSession(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUserFromContext(r.Context())
	if user == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}
	sessionID := r.PathValue("sessionID")

	revoked, err := h.services.Session.RevokeByIDForUser(r.Context(), api.RevokeSessionForUserInput{
		SessionID: sessionID,
		UserID:    user.ID,
	})
	if err != nil {
		h.log.Error("failed to revoke session", "err", err, "user_id", user.ID, "session_id", sessionID)
		h.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error", "message": "Internal server error"})
		return
	}
	if !revoked {
		h.writeError(w, domain.NewError("session_not_found", "Session not found"))
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]string{"message": "Session revoked"})
}

// RevokeManySessions revokes multiple sessions for the authenticated user.
func (h *Handler) RevokeManySessions(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUserFromContext(r.Context())
	if user == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}

	var body struct {
		SessionIDs []string `json:"sessionIds"`
	}
	if !h.decodeJSON(w, r, &body) {
		return
	}
	if err := service.ValidateSessionRevocation(body.SessionIDs); err != nil {
		h.writeError(w, err)
		return
	}

	revoked, err := h.services.Session.RevokeManyForUser(r.Context(), api.RevokeSessionsForUserInput{
		SessionIDs: body.SessionIDs,
		UserID:     user.ID,
	})
	if err != nil {
		h.log.Error("failed to revoke sessions", "err", err, "user_id", user.ID)
		h.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error", "message": "Internal server error"})
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"revoked": revoked})
}

// RevokeAllSessions revokes all other sessions for the authenticated user.
func (h *Handler) RevokeAllSessions(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUserFromContext(r.Context())
	if user == nil {
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Not authenticated"})
		return
	}
	currentSession := middleware.GetSessionFromContext(r.Context())

	if currentSession != nil {
		if err := h.services.Session.RevokeAllExcept(r.Context(), api.RevokeAllSessionsExceptInput{
			UserID:          user.ID,
			ExceptSessionID: currentSession.ID,
		}); err != nil {
			h.log.Error("failed to revoke sessions", "err", err, "user_id", user.ID)
			h.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error", "message": "Internal server error"})
			return
		}
	} else {
		if err := h.services.Session.RevokeAll(r.Context(), user.ID); err != nil {
			h.log.Error("failed to revoke all sessions", "err", err, "user_id", user.ID)
			h.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error", "message": "Internal server error"})
			return
		}
	}
	h.writeJSON(w, http.StatusOK, map[string]string{"message": "Sessions revoked"})
}
