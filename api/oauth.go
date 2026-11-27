package api

import "time"

// InitiateOAuthLinkInput binds provider linking to an authenticated user and session.
// UserID and SessionTokenHash must come from the validated initiating session.
type InitiateOAuthLinkInput struct {
	Provider         string `json:"provider"`
	UserID           string `json:"-"`
	SessionTokenHash string `json:"-"`
}

// CompleteOAuthCallbackInput completes provider login or linking.
// State comes from the callback query; BrowserState and SessionToken come from
// their respective cookies. IP and UserAgent are supplied by the transport.
type CompleteOAuthCallbackInput struct {
	Provider     string `json:"provider"`
	Code         string `json:"code"`
	State        string `json:"state"`
	BrowserState string `json:"-"`
	SessionToken string `json:"-"`
	IP           string `json:"-"`
	UserAgent    string `json:"-"`
}

// UnlinkOAuthInput removes a provider from the authenticated user's account.
type UnlinkOAuthInput struct {
	UserID   string `json:"-"`
	Provider string `json:"provider"`
}

// OAuthCallbackResult contains the session or link result of an OAuth callback.
// Callback handles the OAuth callback for both login and link flows.
// OAuthCallbackResult is Callback's outcome. SessionToken/RefreshToken are
// set on a successful login or registration; RequiresVerification and
// VerifyEmail are set instead when the new/existing account still needs
// email verification before a session is issued; a linking callback (state
// token carries a UserID) sets only IsLink and leaves every other field
// zero — the caller already has a valid session from before the link
// started and must not touch it (no new session is created or returned).
type OAuthCallbackResult struct {
	RequiresInviteVerification bool                 `json:"requiresInviteVerification,omitempty"`
	InviteChallengeID          string               `json:"inviteChallengeId,omitempty"`
	InviteExpiresAt            time.Time            `json:"inviteExpiresAt,omitzero"`
	SessionID                  string               `json:"sessionId,omitempty"` // stable identity for session-bound browser protection
	SessionToken               string               `json:"-"`
	RefreshToken               string               `json:"-"`
	IsNewUser                  bool                 `json:"isNewUser,omitempty"`
	RequiresVerification       bool                 `json:"requiresVerification,omitempty"`
	VerifyEmail                string               `json:"verifyEmail,omitempty"`
	VerificationDelivery       VerificationDelivery `json:"verificationDelivery,omitempty"`
	IsLink                     bool                 `json:"isLink,omitempty"`
	RequiresTwoFactor          bool                 `json:"requiresTwoFactor,omitempty"`
	CodeSent                   bool                 `json:"codeSent,omitempty"`
	TwoFactorChallenge         string               `json:"challengeId,omitempty"`
	TwoFactorExpiresAt         time.Time            `json:"twoFactorExpiresAt,omitzero"`
	bindingToken               string
}

// InitiateOAuthInviteInput starts provider signup using a raw account invitation token.
type InitiateOAuthInviteInput struct {
	Provider    string `json:"provider"`
	InviteToken string `json:"inviteToken"`
}

// VerifyOAuthInviteEmailInput completes email proof before an invited OAuth account
// is created. BindingToken comes from the initiating browser's HttpOnly cookie.
type VerifyOAuthInviteEmailInput struct {
	ChallengeID  string `json:"challengeId"`
	Code         string `json:"code"`
	BindingToken string `json:"-"`
	IP           string `json:"-"`
	UserAgent    string `json:"-"`
}

// BindingToken returns the browser binding credential; it is never serialized.
func (r *OAuthCallbackResult) BindingToken() string { return r.bindingToken }

// NewOAuthCallbackResult attaches a binding credential to an OAuth challenge.
func NewOAuthCallbackResult(result OAuthCallbackResult, bindingToken string) *OAuthCallbackResult {
	result.bindingToken = bindingToken
	return &result
}

// OAuthInitiation gives the HTTP layer the authorization URL and the state to
// bind to the initiating browser in an HttpOnly cookie.
type OAuthInitiation struct {
	URL   string `json:"url"`
	State string `json:"-"`
}
