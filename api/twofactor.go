package api

import (
	"time"

	"github.com/nazimdjebloun/go-auth/domain"
)

// VerifyTwoFactorInput completes a challenge using its code and client binding.
// Browser transports read BindingToken from the binding cookie, never the JSON
// body. Nonbrowser transports preserve it in protected per-client flow storage.
type VerifyTwoFactorInput struct {
	ChallengeID  string `json:"challengeId"`
	BindingToken string `json:"-"`
	Code         string `json:"code"`
	IP           string `json:"-"`
	UserAgent    string `json:"-"`
}

// ResendTwoFactorInput identifies a challenge bound to its initiating client.
type ResendTwoFactorInput struct {
	ChallengeID  string `json:"challengeId"`
	BindingToken string `json:"-"`
}

// EnableTwoFactorInput enables two-factor authentication for the authenticated user.
// UserID and CallerSessionID come from the validated session. With CallerSessionID
// supplied, the zero value of KeepOtherSessions revokes the user's other sessions.
type EnableTwoFactorInput struct {
	ChallengeID       string `json:"challengeId,omitempty"`
	Code              string `json:"code,omitempty"`
	UserID            string `json:"-"`
	Password          string `json:"password"`
	KeepOtherSessions bool   `json:"keepOtherSessions"`
	CallerSessionID   string `json:"-"`
}

// DisableTwoFactorInput authenticates disabling the user's two-factor setting.
type DisableTwoFactorInput struct {
	ChallengeID     string `json:"challengeId,omitempty"`
	Code            string `json:"code,omitempty"`
	CallerSessionID string `json:"-"`
	UserID          string `json:"-"`
	Password        string `json:"password"`
}

// ChallengeResult describes a pending 2FA challenge.
//
// Sent is false when an existing, still-usable challenge was reused rather than
// a new code mailed — the caller gets the same ID back and no second email.
// BindingToken is the HMAC that ties the challenge to the client that started
// it; it is empty when challenge binding is disabled.
type ChallengeResult struct {
	ID           string    `json:"id"`
	Sent         bool      `json:"sent"`
	ExpiresAt    time.Time `json:"expiresAt"`
	BindingToken string    `json:"-"`
}

// VerifyTwoFactorResult is Verify's outcome — the authenticated user, the
// newly issued session, and the raw tokens that go with it.
type VerifyTwoFactorResult struct {
	User         *domain.User    `json:"user"`
	Session      *domain.Session `json:"session"`
	SessionToken string          `json:"-"`
	RefreshToken string          `json:"-"`
}

// TwoFactorAction is the two-factor settings change a challenge confirms.
type TwoFactorAction string

// The two-factor settings changes a challenge can confirm.
const (
	TwoFactorEnable  TwoFactorAction = "enable"
	TwoFactorDisable TwoFactorAction = "disable"
)

// RequestTwoFactorChallengeInput requests a one-time email confirmation for
// an optional 2FA preference change, bound to the authenticated caller session.
type RequestTwoFactorChallengeInput struct {
	UserID          string          `json:"-"`
	CallerSessionID string          `json:"-"`
	Action          TwoFactorAction `json:"action"`
}
