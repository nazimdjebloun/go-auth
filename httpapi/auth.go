package httpapi

import (
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
)

// AuthenticationResponse is the outcome of a step of signing in, signing up
// or reading the current session. Step says what the client does next; the
// other fields are present when that step has them. Session credentials
// never appear in it: they travel only in HttpOnly cookies. ChallengeID
// names a challenge but is not enough to complete one.
//
// A session whose address is not yet verified reads only Step, verify_email,
// and Email from GET /auth/me and POST /auth/refresh: until the address is
// proven, the session does not see the account or itself.
type AuthenticationResponse struct {
	Step                 api.AuthStep             `json:"step"`
	Email                string                   `json:"email,omitempty"`
	User                 *domain.User             `json:"user,omitempty"`
	Session              *domain.Session          `json:"session,omitempty"`
	ChallengeID          string                   `json:"challengeId,omitempty"`
	ExpiresAt            *time.Time               `json:"expiresAt,omitempty"`
	CodeSent             *bool                    `json:"codeSent,omitempty"`
	IsNewUser            bool                     `json:"isNewUser,omitempty"`
	Message              string                   `json:"message,omitempty"`
	VerificationDelivery api.VerificationDelivery `json:"verificationDelivery,omitempty"`
}

// MeResponse is the body of GET /auth/me. With Step authenticated it holds
// the account, its session and HasPassword; with verify_email, only Email.
type MeResponse struct {
	AuthenticationResponse
	// HasPassword reports whether the account can sign in with a password.
	// An account created through a provider has none until it sets one.
	HasPassword *bool `json:"hasPassword,omitempty"`
}

// RegisterRequest is the body of POST /auth/register.
type RegisterRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Name     string `json:"name"`
}

// LoginRequest is the body of POST /auth/login and POST /auth/admin/login.
type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// CSRFTokenResponse is the body of GET /auth/csrf-token. Send Token in the
// X-CSRF-Token header of every unsafe request.
type CSRFTokenResponse struct {
	Token string `json:"token"`
}

// ChangeNameRequest is the body of PUT /auth/name.
type ChangeNameRequest struct {
	Name string `json:"name"`
}
