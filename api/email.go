package api

import "time"

// RequestEmailChangeInput starts confirmation of the current and new addresses.
// Actor is the authenticated account and the session the change is bound to;
// transports must supply both from validated credentials, never JSON.
type RequestEmailChangeInput struct {
	Actor    Actor  `json:"-"`
	NewEmail string `json:"newEmail"`
	Password string `json:"password"`
}

// RequestOwnEmailChangeInput is RequestEmailChangeInput for Account(actor).Email,
// which supplies the actor.
type RequestOwnEmailChangeInput struct {
	NewEmail string
	Password string
}

// EmailChangeResult identifies a pending request without exposing its proofs.
type EmailChangeResult struct {
	RequestID string    `json:"requestId"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// ConfirmEmailChangeInput proves both mailboxes in the initiating session.
type ConfirmEmailChangeInput struct {
	Actor            Actor  `json:"-"`
	RequestID        string `json:"requestId"`
	CurrentEmailCode string `json:"currentEmailCode"`
	NewEmailCode     string `json:"newEmailCode"`
}

// ConfirmOwnEmailChangeInput is ConfirmEmailChangeInput for Account(actor).Email.
type ConfirmOwnEmailChangeInput struct {
	RequestID        string
	CurrentEmailCode string
	NewEmailCode     string
}

// ResendEmailChangeInput rotates the current or new address's code.
type ResendEmailChangeInput struct {
	Actor       Actor  `json:"-"`
	RequestID   string `json:"requestId"`
	Destination string `json:"destination"`
}

// ResendOwnEmailChangeInput is ResendEmailChangeInput for Account(actor).Email.
// Destination is "current" or "new".
type ResendOwnEmailChangeInput struct {
	RequestID   string
	Destination string
}

// CancelEmailChangeInput cancels only the caller's named pending request.
type CancelEmailChangeInput struct {
	Actor     Actor  `json:"-"`
	RequestID string `json:"requestId"`
}
