package httpapi

import (
	"time"

	"github.com/nazimdjebloun/go-auth/api"
)

// VerifyTwoFactorRequest is the body of POST /auth/2fa/verify.
type VerifyTwoFactorRequest struct {
	ChallengeID string `json:"challengeId"`
	Code        string `json:"code"`
}

// ResendTwoFactorRequest is the body of POST /auth/2fa/resend.
type ResendTwoFactorRequest struct {
	ChallengeID string `json:"challengeId"`
}

// TwoFactorSettingsChallengeRequest is the body of
// POST /auth/2fa/settings/challenge.
type TwoFactorSettingsChallengeRequest struct {
	Action api.TwoFactorAction `json:"action"`
}

// TwoFactorChallengeResponse is the body of POST /auth/2fa/settings/challenge.
// CodeSent is false when a still-valid code was kept instead of sending a
// new one.
type TwoFactorChallengeResponse struct {
	ChallengeID string    `json:"challengeId"`
	CodeSent    bool      `json:"codeSent"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

// EnableTwoFactorRequest is the body of POST /auth/2fa/enable. It proves the
// caller with either Password or, for an account without one, ChallengeID
// and Code from POST /auth/2fa/settings/challenge. Without
// KeepOtherSessions, enabling signs out every other session.
type EnableTwoFactorRequest struct {
	ChallengeID       string `json:"challengeId,omitempty"`
	Code              string `json:"code,omitempty"`
	Password          string `json:"password,omitempty"`
	KeepOtherSessions bool   `json:"keepOtherSessions,omitempty"`
}

// DisableTwoFactorRequest is the body of POST /auth/2fa/disable. It proves
// the caller the same way as EnableTwoFactorRequest.
type DisableTwoFactorRequest struct {
	ChallengeID string `json:"challengeId,omitempty"`
	Code        string `json:"code,omitempty"`
	Password    string `json:"password,omitempty"`
}
