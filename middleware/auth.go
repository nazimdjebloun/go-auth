package middleware

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/sessioncontext"
)

type ctxKey string

// Each AuthMiddleware instance owns a distinct, non-zero-sized context key.
// Public identity setters cannot manufacture proof of authentication.
type authenticatedRequestKey struct{ marker byte }

type authenticatedRequest struct {
	scope   sessioncontext.Scope
	cookie  string
	session *domain.Session
	user    *domain.User
}

const (
	ctxSession ctxKey = "session"
	ctxUser    ctxKey = "user"
)

// GetSessionFromContext returns the session stored in the context.
func GetSessionFromContext(ctx context.Context) *domain.Session {
	v, _ := ctx.Value(ctxSession).(*domain.Session)
	return v
}

// GetUserFromContext returns the user stored in the context.
func GetUserFromContext(ctx context.Context) *domain.User {
	v, _ := ctx.Value(ctxUser).(*domain.User)
	return v
}

// ContextWithUser stores a user in the context.
func ContextWithUser(ctx context.Context, user *domain.User) context.Context {
	return context.WithValue(ctx, ctxUser, user)
}

// ContextWithSession stores a session in the context.
func ContextWithSession(ctx context.Context, session *domain.Session) context.Context {
	return context.WithValue(ctx, ctxSession, session)
}

// SessionAuthenticator supplies the session operations authentication needs.
// Implementations must preserve the same refresh and liveness semantics as
// the library's SessionService.
type SessionAuthenticator interface {
	ValidateWithUser(ctx context.Context, token string) (*domain.Session, *domain.User, error)
	RefreshSession(ctx context.Context, rawRefreshToken string) (*api.SessionResult, error)
	Touch(ctx context.Context, input api.TouchSessionInput) error
}

// UserLookup resolves the session owner after a successful token refresh.
type UserLookup interface {
	GetByID(ctx context.Context, id string) (*domain.User, error)
}

// AuthMiddleware authenticates requests using session cookies.
func AuthMiddleware(sessionSvc SessionAuthenticator, cookies CookieSettings, userRepo UserLookup, logger *slog.Logger) func(http.Handler) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	key := &authenticatedRequestKey{}
	return func(next http.Handler) http.Handler {
		return BrowserSession(logger, false)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			selected := cookies.ForRequest(r)
			cookie, _ := r.Cookie(selected.Name)
			var credential string
			if cookie != nil {
				credential = cookie.Value
			}
			if authenticated, ok := r.Context().Value(key).(authenticatedRequest); ok &&
				authenticated.scope == sessioncontext.Current(r.Context()) &&
				authenticated.cookie == credential &&
				authenticated.session == GetSessionFromContext(r.Context()) &&
				authenticated.user == GetUserFromContext(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}
			session, user, rawToken := resolveSession(w, r, sessionSvc, selected, userRepo, logger)
			if session == nil || user == nil {
				return
			}

			if err := sessionSvc.Touch(r.Context(), api.TouchSessionInput{
				Token:        rawToken,
				LastActiveAt: session.LastActiveAt,
			}); err != nil {
				logger.Warn("goauth: update session activity", "err", err)
			}

			ctx := context.WithValue(r.Context(), ctxSession, session)
			ctx = context.WithValue(ctx, ctxUser, user)
			ctx = context.WithValue(ctx, key, authenticatedRequest{
				scope: sessioncontext.Current(ctx), cookie: credential, session: session, user: user,
			})
			next.ServeHTTP(w, r.WithContext(ctx))
		}))
	}
}

// resolveSession attempts to validate the session cookie. If the session is
// expired, it transparently refreshes using the refresh cookie before giving up.
// Rejections are logged at a level reflecting how actionable they are: routine
// cases (missing cookie, expired session) at Debug/Info, and rejections of an
// otherwise-valid session (banned or deleted user) at Warn.
func resolveSession(w http.ResponseWriter, r *http.Request, sessionSvc SessionAuthenticator, cookies CookieSettings, userRepo UserLookup, logger *slog.Logger) (*domain.Session, *domain.User, string) {
	cookie, err := r.Cookie(cookies.Name)
	if err == nil && !sessioncontext.Matches(r.Context(), cookie.Value) {
		err = http.ErrNoCookie
	}
	if err != nil {
		// Debug: fires on every unauthenticated request, deliberately below default log level to avoid flooding — raise handler level to Debug to see these.
		logRejectedRequest(r, logger, slog.LevelDebug, "auth rejected", "missing session cookie")
		// No cookie means the visitor never signed in (or signed out), not that a
		// session expired: session_expired is reserved for a presented session.
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error":   "unauthorized",
			"message": "Sign in required",
		}, logger)
		return nil, nil, ""
	}

	// One query for both: the user this resolves is always the session's owner,
	// so a separate lookup would be a second round trip whose WHERE clause the
	// first already determined. The refresh branch below still needs its own
	// user lookup — RefreshSession returns only a session.
	var session *domain.Session
	var user *domain.User
	if snapshot, ok := r.Context().Value(sessionSnapshotKey{}).(sessionSnapshot); ok && snapshot.token == cookie.Value {
		session, user, err = snapshot.session, snapshot.user, snapshot.err
	} else {
		session, user, err = sessionSvc.ValidateWithUser(r.Context(), cookie.Value)
	}
	if err != nil {
		if !errors.Is(err, domain.ErrSessionExpired) {
			if !isSessionRejection(err) {
				writeAuthBackendError(w, r, logger, "session validation", err)
				return nil, nil, ""
			}
			logRejectedRequest(r, logger, slog.LevelInfo, "auth rejected", "invalid session")
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error":   "unauthorized",
				"message": "Invalid session",
			}, logger)
			return nil, nil, ""
		}

		// Session expired — try transparent refresh before giving up.
		refreshCookie, rcErr := r.Cookie(cookies.RefreshName)
		if rcErr != nil || refreshCookie.Value == "" {
			logRejectedRequest(r, logger, slog.LevelInfo, "auth rejected", "session expired without refresh cookie")
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error":   "session_expired",
				"message": "Session has expired",
			}, logger)
			return nil, nil, ""
		}

		refreshResult, refreshErr := sessionSvc.RefreshSession(r.Context(), refreshCookie.Value)
		if refreshErr != nil {
			if !isSessionRejection(refreshErr) {
				writeAuthBackendError(w, r, logger, "session refresh", refreshErr)
				return nil, nil, ""
			}
			// Warn: cannot distinguish "both cookies just expired" from "possible token replay", so default to visibility.
			logRejectedRequest(r, logger, slog.LevelWarn, "auth rejected", "session refresh failed")
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error":   "session_expired",
				"message": "Session has expired",
			}, logger)
			return nil, nil, ""
		}

		// Rotation has committed. Deliver the new credentials even if the
		// subsequent user lookup fails, so a retry can use the current tokens.
		SetSessionCookie(w, cookies, refreshResult.SessionToken)
		SetRefreshCookie(w, cookies, refreshResult.RefreshToken)

		session = refreshResult.Session

		user, err = userRepo.GetByID(r.Context(), session.UserID)
		if err != nil && !errors.Is(err, domain.ErrUserNotFound) {
			writeAuthBackendError(w, r, logger, "user lookup after refresh", err)
			return nil, nil, ""
		}
		if err != nil || user == nil {
			logRejectedRequest(r, logger, slog.LevelWarn, "auth rejected", "user not found after refresh", slog.String("user_id", session.UserID))
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error":   "unauthorized",
				"message": "User not found",
			}, logger)
			return nil, nil, ""
		}

		if user.IsBanned {
			logRejectedRequest(r, logger, slog.LevelWarn, "auth rejected", "user banned", slog.String("user_id", user.ID))
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":   "user_banned",
				"message": "This account has been banned",
			}, logger)
			return nil, nil, ""
		}

		return session, user, refreshResult.SessionToken
	}

	if user == nil {
		logRejectedRequest(r, logger, slog.LevelWarn, "auth rejected", "user not found", slog.String("user_id", session.UserID))
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error":   "unauthorized",
			"message": "User not found",
		}, logger)
		return nil, nil, ""
	}

	if user.IsBanned {
		logRejectedRequest(r, logger, slog.LevelWarn, "auth rejected", "user banned", slog.String("user_id", user.ID))
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":   "user_banned",
			"message": "This account has been banned",
		}, logger)
		return nil, nil, ""
	}

	return session, user, cookie.Value
}

// Only known credential/liveness failures are authentication rejections.
// An unknown error (including an internal AuthError) must fail as a server fault.
func isSessionRejection(err error) bool {
	for _, expected := range []error{
		domain.ErrSessionNotFound, domain.ErrSessionExpired, domain.ErrSessionRevoked,
		domain.ErrInvalidRefreshToken, domain.ErrRefreshExpired,
		domain.ErrTokenAlreadyRotated, domain.ErrMaxLifetimeExceeded,
	} {
		if errors.Is(err, expected) {
			return true
		}
	}
	return false
}

func writeAuthBackendError(w http.ResponseWriter, r *http.Request, logger *slog.Logger, operation string, err error) {
	logRejectedRequest(r, logger, slog.LevelError, "auth backend failure", operation, slog.Any("err", err))
	writeJSON(w, http.StatusInternalServerError, domain.ErrInternal, logger)
}

// RequireRole permits only users with the given application role.
func RequireRole(role domain.Role, logger *slog.Logger) func(http.Handler) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user := GetUserFromContext(r.Context())
			if user == nil || user.Role != role {
				attrs := []slog.Attr{}
				if user != nil {
					attrs = append(attrs, slog.String("user_id", user.ID))
				}
				logRejectedRequest(r, logger, slog.LevelWarn, "auth rejected", "insufficient permissions", attrs...)
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error":   "forbidden",
					"message": "Insufficient permissions",
				}, logger)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAdminSession checks the current role and the session's second-factor
// assurance. Configure requireTwoFactor for mandatory admin/global policies;
// a user's enabled flag also requires assurance. Wrap it with AuthMiddleware.
func RequireAdminSession(requireTwoFactor bool, logger *slog.Logger) func(http.Handler) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return func(next http.Handler) http.Handler {
		assurance := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user := GetUserFromContext(r.Context())
			if requireTwoFactor || user.TwoFactorEnabled {
				session := GetSessionFromContext(r.Context())
				if session == nil || session.UserID != user.ID || session.TwoFactorVerifiedAt == nil || session.TwoFactorVerifiedAt.IsZero() {
					writeJSON(w, http.StatusForbidden, domain.ErrTwoFactorRequired, logger)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
		return RequireRole(domain.RoleAdmin, logger)(assurance)
	}
}
