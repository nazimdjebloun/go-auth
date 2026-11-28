// Package handler implements the go-auth HTTP endpoints.
package handler

import (
	"log/slog"
	"net/http"

	"github.com/nazimdjebloun/go-auth/domain"

	"github.com/nazimdjebloun/go-auth/internal/httpmw"
	"github.com/nazimdjebloun/go-auth/internal/service"
	"github.com/nazimdjebloun/go-auth/internal/storage"
)

// Deps is the set of services a Handler needs. It is named for what it is —
// a dependency bundle — rather than Services, which collided with the
// goauth.Services a consumer actually reads off Auth.
type Deps struct {
	RequireEmailVerification bool
	AppPermissions           *service.AppPermissionsService
	OrgPermissions           *service.OrgPermissionsService
	Email                    *service.EmailService
	Auth                     *service.AuthService
	Password                 *service.PasswordService
	Session                  *service.SessionService
	Verify                   *service.VerificationService
	Invite                   *service.InviteService
	Admin                    *service.AdminService
	OAuth                    *service.OAuthService
	Org                      *service.OrgService
	OrgInvite                *service.OrgInviteService
	TwoFactor                *service.TwoFactorService
	AuditLog                 storage.AuditLogRepository
}

// Handler serves the go-auth HTTP endpoints.
type Handler struct {
	services     Deps
	log          *slog.Logger
	csrfTokenCfg *httpmw.CSRFTokenConfig
	// cookies is the resolved session/refresh cookie scope, built once in
	// New() via cookiesFromSession and pushed here at construction — handlers
	// never pull cookie names off the session service.
	cookies httpmw.CookieSettings
	// clientIP says how far to trust a forwarding header when recording the
	// address a login came from. Zero value trusts nothing and uses the
	// transport address, which is correct for a directly-exposed server.
	clientIP httpmw.ClientIPConfig
}

// New returns a handler with default HTTP settings.
func New(s Deps) *Handler {
	return &Handler{services: s, log: slog.Default(), cookies: httpmw.DefaultCookieSettings()}
}

// NewWithLogger returns a handler with the given HTTP settings.
func NewWithLogger(s Deps, logger *slog.Logger, csrfTokenCfg *httpmw.CSRFTokenConfig, clientIP httpmw.ClientIPConfig, cookies httpmw.CookieSettings) *Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handler{services: s, log: logger, csrfTokenCfg: csrfTokenCfg, clientIP: clientIP, cookies: cookies}
}

// ip is the address to record for r — see httpmw.ClientIP.
func (h *Handler) ip(r *http.Request) string {
	return httpmw.ClientIP(r, h.clientIP)
}

func (h *Handler) issueSessionCookies(w http.ResponseWriter, r *http.Request, session *domain.Session, token, refresh string) bool {
	if session == nil {
		h.writeError(w, domain.ErrInternal)
		return false
	}
	if err := httpmw.SetAuthenticationCookies(w, r, h.cookies, h.csrfTokenCfg, session.ID, token, refresh); err != nil {
		h.log.Error("issue authentication cookies", "err", err)
		h.writeError(w, domain.ErrInternal)
		return false
	}
	return true
}

func (h *Handler) clearSessionCookies(w http.ResponseWriter, r *http.Request) bool {
	if err := httpmw.ClearAuthenticationCookies(w, r, h.cookies, h.csrfTokenCfg); err != nil {
		h.log.Error("clear authentication cookies", "err", err)
		h.writeError(w, domain.ErrInternal)
		return false
	}
	return true
}

// rotateCSRF protects credential changes that retain the current session.
func (h *Handler) rotateCSRF(w http.ResponseWriter, r *http.Request) bool {
	if err := httpmw.RotateCSRFToken(w, r, h.csrfTokenCfg); err != nil {
		h.log.Error("rotate CSRF token", "err", err)
		h.writeError(w, domain.ErrInternal)
		return false
	}
	return true
}
