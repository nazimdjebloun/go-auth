package api

import (
	"time"

	"github.com/nazimdjebloun/go-auth/domain"
)

// HardDeleteInviteInput identifies an invitation and the trusted administrator.
type HardDeleteInviteInput struct {
	InviteID       string `json:"inviteId"`
	ActorID        string `json:"-"`
	ActorSessionID string `json:"-"`
}

// RevokeInviteInput identifies an invitation and the trusted administrator.
type RevokeInviteInput struct {
	InviteID       string `json:"inviteId"`
	ActorID        string `json:"-"`
	ActorSessionID string `json:"-"`
}

// ResendInviteEmailInput identifies an invitation and the trusted administrator.
type ResendInviteEmailInput struct {
	InviteID       string `json:"inviteId"`
	ActorID        string `json:"-"`
	ActorSessionID string `json:"-"`
}

// BulkSendInvitesInput is the input for bulk send, which is keyed by address
// rather than by ID — the invites don't exist yet.
type BulkSendInvitesInput struct {
	Emails         []string
	ActorID        string
	ActorSessionID string `json:"-"`
}

// BulkInviteFailure names the invite (by ID, or by email for a send) that
// didn't succeed, with the same stable code a single call would have returned.
type BulkInviteFailure struct {
	InviteID string `json:"inviteId,omitempty"`
	Email    string `json:"email,omitempty"`
	Code     string `json:"code"`
	Message  string `json:"message"`
}

// BulkInviteIDsInput is the input for the ID-keyed bulk actions.
type BulkInviteIDsInput struct {
	InviteIDs      []string
	ActorID        string
	ActorSessionID string `json:"-"`
}

// BulkInviteResult reports per-item outcome, not overall success.
type BulkInviteResult struct {
	Succeeded []string            `json:"succeeded"`
	Failed    []BulkInviteFailure `json:"failed"`
}

// CompleteInviteRegistrationInput contains values used to register from an invitation.
type CompleteInviteRegistrationInput struct {
	Code            string
	Name            string
	Password        string
	ConfirmPassword string
	IP              string
	UserAgent       string
}

// CompleteInviteRegistrationResult contains the registered user and session.
type CompleteInviteRegistrationResult struct {
	User         *domain.User    `json:"user"`
	Session      *domain.Session `json:"session,omitempty"`
	SessionToken string          `json:"-"`
	RefreshToken string          `json:"-"`

	RequiresTwoFactor  bool      `json:"requiresTwoFactor,omitempty"`
	CodeSent           bool      `json:"codeSent,omitempty"`
	TwoFactorChallenge string    `json:"challengeId,omitempty"`
	TwoFactorExpiresAt time.Time `json:"twoFactorExpiresAt,omitzero"`

	bindingToken string // see RegisterResult.bindingToken
}

// BindingToken returns the challenge binding token for the handler to set as a
// cookie. Not serialized — see RegisterResult.bindingToken.
func (r *CompleteInviteRegistrationResult) BindingToken() string { return r.bindingToken }

// CreateInviteInput contains values used to create an account invitation.
type CreateInviteInput struct {
	Email          string
	AdminID        string
	ActorSessionID string `json:"-"`
}

// ListInvitesInput contains account invitation filters.
type ListInvitesInput struct {
	ActorID        string
	ActorSessionID string `json:"-"`
	Offset         int
	Limit          int
	Search         string
	Status         string
	OrderBy        InviteSortField
	OrderDirection SortDirection
}

// NewCompleteInviteRegistrationResult attaches the challenge binding token without serializing it.
func NewCompleteInviteRegistrationResult(result CompleteInviteRegistrationResult, bindingToken string) *CompleteInviteRegistrationResult {
	result.bindingToken = bindingToken
	return &result
}
