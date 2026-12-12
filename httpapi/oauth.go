package httpapi

import "time"

// OAuthURLResponse is the body of the routes that start a provider flow:
// send the browser to URL.
type OAuthURLResponse struct {
	URL string `json:"url"`
}

// OAuthCallbackParams is what a provider sends back to the OAuth callback:
// the query of GET /auth/oauth/{provider}/callback, or the form body of its
// POST for providers that use response_mode=form_post. Without either value
// the callback redirects with error=invalid_request.
type OAuthCallbackParams struct {
	Code  string `json:"code" query:"code" required:"true"`
	State string `json:"state" query:"state" required:"true"`
}

// StartOAuthInviteRequest is the body of POST /auth/oauth/{provider}/invite.
// Code is the token from the invitation link.
type StartOAuthInviteRequest struct {
	Code string `json:"code"`
}

// VerifyOAuthInviteRequest is the body of POST /auth/oauth/invite/verify:
// the challenge from the callback redirect and the code mailed to the
// invited address.
type VerifyOAuthInviteRequest struct {
	ChallengeID string `json:"challengeId"`
	Code        string `json:"code"`
}

// ConnectedProvider is a provider account linked to the caller's account,
// without its tokens or provider user ID.
type ConnectedProvider struct {
	Provider  string    `json:"provider"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	AvatarURL string    `json:"avatarUrl"`
	CreatedAt time.Time `json:"createdAt"`
}

// ConnectedProvidersResponse is the body of GET /auth/oauth/providers.
type ConnectedProvidersResponse struct {
	Providers []ConnectedProvider `json:"providers"`
}
