package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"html/template"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/httpapi"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
	"github.com/nazimdjebloun/go-auth/internal/service"
	"github.com/nazimdjebloun/go-auth/internal/sessioncontext"
)

// OAuthHandlers serves OAuth endpoints.
type OAuthHandlers struct {
	oauth        *service.OAuthService
	baseURL      string
	csrfTokenCfg *httpmw.CSRFTokenConfig
	// cookies is the resolved session/refresh cookie scope, pushed at
	// construction like Handler.cookies — see handler.go.
	cookies httpmw.CookieSettings
	// clientIP — see Handler.clientIP.
	clientIP  httpmw.ClientIPConfig
	log       *slog.Logger
	twoFactor *service.TwoFactorService
}

// AttachTwoFactor provides challenge cookie settings for OAuth admin login.
func (h *OAuthHandlers) AttachTwoFactor(twoFactor *service.TwoFactorService) { h.twoFactor = twoFactor }

// NewOAuthHandlers returns OAuth HTTP handlers.
func NewOAuthHandlers(oauth *service.OAuthService, baseURL string, csrfTokenCfg *httpmw.CSRFTokenConfig, clientIP httpmw.ClientIPConfig, cookies httpmw.CookieSettings, logger *slog.Logger) *OAuthHandlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &OAuthHandlers{
		oauth:        oauth,
		baseURL:      baseURL,
		csrfTokenCfg: csrfTokenCfg,
		clientIP:     clientIP,
		cookies:      cookies,
		log:          logger,
	}
}

func (h *OAuthHandlers) disabled() bool {
	return h.oauth == nil
}

// Initiate starts an OAuth login.
// GET /auth/oauth/{provider}
func (h *OAuthHandlers) Initiate(w http.ResponseWriter, r *http.Request) {
	if h.disabled() {
		h.writeError(w, domain.ErrProviderNotFound)
		return
	}
	provider := r.PathValue("provider")
	flow, err := h.oauth.Initiate(r.Context(), provider)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.setOAuthStateCookie(w, flow.State, 600)
	h.writeJSON(w, http.StatusOK, map[string]string{"url": flow.URL})
}

// InitiateLink starts linking an OAuth provider.
// POST /auth/oauth/{provider}/link — requires auth
func (h *OAuthHandlers) InitiateLink(w http.ResponseWriter, r *http.Request) {
	if h.disabled() {
		h.writeError(w, domain.ErrProviderNotFound)
		return
	}
	user := httpmw.User(r.Context())
	session := httpmw.Session(r.Context())
	if user == nil || session == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}

	provider := r.PathValue("provider")
	flow, err := h.oauth.InitiateLink(r.Context(), api.InitiateOAuthLinkInput{
		Provider:         provider,
		UserID:           user.ID,
		SessionTokenHash: session.TokenHash,
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.setOAuthStateCookie(w, flow.State, 600)
	h.writeJSON(w, http.StatusOK, map[string]string{"url": flow.URL})
}

func (h *OAuthHandlers) oauthStateCookie(state string, maxAge int) *http.Cookie {
	hash := sha256.Sum256([]byte(state))
	name := "goauth_oauth_" + hex.EncodeToString(hash[:8])
	sameSite := http.SameSiteLaxMode
	if h.cookies.Secure {
		name = "__Host-" + name
		// Some providers deliver callbacks through cross-site form POST.
		sameSite = http.SameSiteNoneMode
	}
	cookie := &http.Cookie{Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	cookie.Name = name
	cookie.Value = state
	cookie.Path = "/"
	cookie.MaxAge = maxAge
	cookie.Expires = time.Now().Add(time.Duration(maxAge) * time.Second)
	cookie.Secure = h.cookies.Secure
	cookie.SameSite = sameSite
	return cookie
}

func (h *OAuthHandlers) setOAuthStateCookie(w http.ResponseWriter, state string, maxAge int) {
	http.SetCookie(w, h.oauthStateCookie(state, maxAge))
}

// Parse only OAuth's supported representations. FormValue implicitly accepts
// multipart uploads whose temporary files belong to a copied middleware request.
func parseOAuthCallback(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	if r.Method != http.MethodPost {
		return url.ParseQuery(r.URL.RawQuery)
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return nil, errors.New("unsupported oauth callback content type")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	return r.Form, nil
}

// Callback completes an OAuth login or provider link.
// GET /auth/oauth/{provider}/callback, POST /auth/oauth/{provider}/callback
func (h *OAuthHandlers) Callback(w http.ResponseWriter, r *http.Request) {
	if h.disabled() {
		h.writeError(w, domain.ErrProviderNotFound)
		return
	}
	provider := r.PathValue("provider")
	form, parseErr := parseOAuthCallback(w, r)
	code := form.Get("code")
	state := form.Get("state")
	r = r.WithContext(sessioncontext.With(r.Context(), sessioncontext.Of(state)))

	if parseErr != nil || code == "" || state == "" {
		redirectURL := h.baseURL + "/auth/callback?error=invalid_request&provider=" + url.QueryEscape(provider)
		http.Redirect(w, r, redirectURL, http.StatusFound)
		return
	}
	stateCookie, cookieErr := r.Cookie(h.oauthStateCookie(state, 0).Name)
	browserState := ""
	if cookieErr == nil {
		browserState = stateCookie.Value
		h.setOAuthStateCookie(w, state, -1)
	}
	sessionToken := ""
	if sessionCookie, err := r.Cookie(h.cookies.ForRequest(r).Name); err == nil {
		sessionToken = sessionCookie.Value
	}

	result, err := h.oauth.Callback(r.Context(), api.CompleteOAuthCallbackInput{
		Provider:     provider,
		Code:         code,
		State:        state,
		BrowserState: browserState,
		SessionToken: sessionToken,
		IP:           httpmw.ClientIP(r, h.clientIP),
		UserAgent:    r.UserAgent(),
	})
	if err != nil {
		errCode := "internal_error"
		var authErr *domain.AuthError
		if errors.As(err, &authErr) {
			errCode = authErr.Code
		}
		redirectURL := h.baseURL + "/auth/callback?error=" + url.QueryEscape(errCode) + "&provider=" + url.QueryEscape(provider)
		http.Redirect(w, r, redirectURL, http.StatusFound)
		return
	}

	if result.RequiresInviteVerification {
		http.SetCookie(w, h.inviteBindingCookie(result.BindingToken(), int(time.Until(result.InviteExpiresAt).Seconds())))
		http.Redirect(w, r, h.baseURL+"/auth/callback?step=verify_invite_email&challengeId="+url.QueryEscape(result.InviteChallengeID), http.StatusFound)
		return
	}
	if result.IsLink {
		if !h.rotateCSRF(w, r) {
			return
		}
		// The caller already had a valid session before starting the link
		// flow — Callback issued no new one, so there's nothing to write.
		// Must not fall through to writeCookieRedirect: an empty
		// SessionToken there would blank the caller's live session cookie.
		http.Redirect(w, r, h.baseURL+"/auth/callback?step=linked", http.StatusFound)
		return
	}

	if result.RequiresVerification {
		params := url.Values{
			"step": {string(api.StepVerifyEmail)}, "provider": {provider},
			"verificationDelivery": {string(result.VerificationDelivery)},
		}
		redirectURL := h.baseURL + "/auth/callback?" + params.Encode()
		http.Redirect(w, r, redirectURL, http.StatusFound)
		return
	}
	if result.RequiresTwoFactor {
		if h.twoFactor == nil {
			http.Redirect(w, r, h.baseURL+"/auth/callback?error=internal_error", http.StatusFound)
			return
		}
		if !h.twoFactor.BindingDisabled() && result.BindingToken() != "" {
			http.SetCookie(w, newBindingCookie(bindingCookieParams{
				name: h.challengeCookieName(r), value: result.BindingToken(),
				path: "/", secure: h.cookies.Secure,
				sameSite: h.cookies.SameSite, maxAge: int(h.twoFactor.CookieTTL().Seconds()),
			}))
		}
		params := url.Values{
			"step": {string(api.StepTwoFactor)}, "provider": {provider},
			"challengeId": {result.TwoFactorChallenge},
			"expiresAt":   {result.TwoFactorExpiresAt.Format(time.RFC3339)},
		}
		http.Redirect(w, r, h.baseURL+"/auth/callback?"+params.Encode(), http.StatusFound)
		return
	}

	redirectURL := h.baseURL + "/auth/callback?step=authenticated"
	h.writeCookieRedirect(w, r, result.SessionID, result.SessionToken, result.RefreshToken, redirectURL)
}

// writeCookieRedirect returns a small HTML page that sets cookies via Set-Cookie headers
// then redirects via JS. This is needed because Set-Cookie headers on cross-origin
// 302 redirects are unreliable in some browsers.
func (h *OAuthHandlers) writeCookieRedirect(w http.ResponseWriter, r *http.Request, sessionID, sessionToken, refreshToken, redirectURL string) {
	if err := httpmw.SetAuthenticationCookies(w, r, h.cookies, h.csrfTokenCfg, sessionID, sessionToken, refreshToken); err != nil {
		h.log.Error("issue OAuth cookies", "err", err)
		h.writeError(w, domain.ErrInternal)
		return
	}

	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if err := cookieRedirectPage.Execute(w, redirectURL); err != nil {
		h.log.Warn("oauth redirect response write failed", "err", err)
	}
}

// cookieRedirectPage escapes the URL for each place it appears: a JavaScript
// string inside <script> and a URL attribute in <noscript>. Go's %q quoting,
// used before, is neither: it does not escape "</script>" or "<!--", and an
// HTML attribute does not honor its backslash escapes. Today the URL is
// BaseURL plus a fixed path, but the page must stay safe for any caller.
var cookieRedirectPage = template.Must(template.New("oauth-redirect").Parse(`<!DOCTYPE html><html><head><title>Redirecting...</title></head><body>
<script>window.location.replace({{.}});</script>
<noscript>JavaScript required. <a href="{{.}}">Click here</a>.</noscript>
</body></html>`))

// Unlink removes an OAuth provider from the authenticated user.
// POST /auth/oauth/{provider}/unlink — requires auth
func (h *OAuthHandlers) Unlink(w http.ResponseWriter, r *http.Request) {
	if h.disabled() {
		h.writeError(w, domain.ErrProviderNotFound)
		return
	}
	user := httpmw.User(r.Context())
	if user == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}

	provider := r.PathValue("provider")
	if err := h.oauth.Unlink(r.Context(), api.UnlinkOAuthInput{
		UserID:   user.ID,
		Provider: provider,
	}); err != nil {
		h.writeError(w, err)
		return
	}
	if !h.rotateCSRF(w, r) {
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Provider unlinked"})
}

// ListConnected returns the authenticated user's linked providers.
// GET /auth/oauth/providers — requires auth
func (h *OAuthHandlers) ListConnected(w http.ResponseWriter, r *http.Request) {
	if h.disabled() {
		h.writeError(w, domain.ErrProviderNotFound)
		return
	}
	user := httpmw.User(r.Context())
	if user == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}

	accounts, err := h.oauth.ListConnected(r.Context(), user.ID)
	if err != nil {
		h.writeError(w, err)
		return
	}

	// Return only safe fields — no access/refresh tokens
	type safeAccount struct {
		Provider      string `json:"provider"`
		ProviderEmail string `json:"email"`
		ProviderName  string `json:"name"`
		AvatarURL     string `json:"avatarUrl"`
		CreatedAt     string `json:"createdAt"`
	}
	safe := make([]safeAccount, len(accounts))
	for i, a := range accounts {
		safe[i] = safeAccount{
			Provider:      a.Provider,
			ProviderEmail: a.ProviderEmail,
			ProviderName:  a.ProviderName,
			AvatarURL:     a.AvatarURL,
			CreatedAt:     a.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
		}
	}
	h.writeJSON(w, http.StatusOK, map[string]interface{}{"providers": safe})
}

func (h *OAuthHandlers) rotateCSRF(w http.ResponseWriter, r *http.Request) bool {
	if err := httpmw.RotateCSRFToken(w, r, h.csrfTokenCfg); err != nil {
		h.log.Error("rotate OAuth CSRF token", "err", err)
		h.writeError(w, domain.ErrInternal)
		return false
	}
	return true
}

func (h *OAuthHandlers) challengeCookieName(r *http.Request) string {
	cookies := h.cookies.ForRequest(r)
	if cookies.ChallengeName != "" {
		return cookies.ChallengeName
	}
	return h.twoFactor.CookieName()
}
