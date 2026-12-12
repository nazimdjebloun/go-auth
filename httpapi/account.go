package httpapi

import "time"

// VerifyEmailRequest is the body of POST /auth/verify-email. The code alone
// identifies the account; Email is accepted for clients that send it.
type VerifyEmailRequest struct {
	Email string `json:"email,omitempty"`
	Code  string `json:"code"`
}

// ResendVerificationRequest is the body of POST /auth/verify-email/resend.
// Signed out, Email names the address. Signed in, the body is empty or
// omitted, and the code goes to the session's account.
type ResendVerificationRequest struct {
	Email *string `json:"email,omitempty"`
}

// ResendVerificationResponse is the body of POST /auth/verify-email/resend.
// CodeSent and ExpiresAt are set only for a signed-in caller; signed out, the
// response does not reveal whether the address has an account.
type ResendVerificationResponse struct {
	Message   string     `json:"message"`
	CodeSent  *bool      `json:"codeSent,omitempty"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

// ForgotPasswordRequest is the body of POST /auth/forgot-password.
type ForgotPasswordRequest struct {
	Email string `json:"email"`
}

// ResetPasswordRequest is the body of POST /auth/reset-password. Code is the
// token from the reset link.
type ResetPasswordRequest struct {
	Code        string `json:"code"`
	NewPassword string `json:"newPassword"`
}

// ChangePasswordRequest is the body of POST /auth/change-password.
type ChangePasswordRequest struct {
	OldPassword string `json:"oldPassword"`
	NewPassword string `json:"newPassword"`
}

// ConfirmSetPasswordRequest is the body of POST /auth/set-password/confirm,
// which gives a password to an account that has none.
type ConfirmSetPasswordRequest struct {
	UserID      string `json:"userId"`
	Code        string `json:"code"`
	NewPassword string `json:"newPassword"`
}

// DeleteAccountRequest is the body of DELETE /auth/account, for an account
// with a password.
type DeleteAccountRequest struct {
	Password string `json:"password"`
}

// ConfirmDeleteAccountRequest is the body of POST /auth/account/delete/confirm,
// for an account without a password. Code is the one mailed by
// POST /auth/account/delete/request.
type ConfirmDeleteAccountRequest struct {
	Code string `json:"code"`
}

// RequestEmailChangeRequest is the body of POST /auth/email/change/request.
type RequestEmailChangeRequest struct {
	NewEmail string `json:"newEmail"`
	Password string `json:"password"`
}

// ConfirmEmailChangeRequest is the body of POST /auth/email/change/confirm:
// the codes mailed to the current and the new address.
type ConfirmEmailChangeRequest struct {
	RequestID        string `json:"requestId"`
	CurrentEmailCode string `json:"currentEmailCode"`
	NewEmailCode     string `json:"newEmailCode"`
}

// EmailChangeDestination is the address of an email change a code goes to.
type EmailChangeDestination string

// The two addresses of an email change.
const (
	EmailChangeCurrent EmailChangeDestination = "current"
	EmailChangeNew     EmailChangeDestination = "new"
)

// Enum returns the destinations.
func (EmailChangeDestination) Enum() []string {
	return []string{string(EmailChangeCurrent), string(EmailChangeNew)}
}

// ResendEmailChangeRequest is the body of POST /auth/email/change/resend.
type ResendEmailChangeRequest struct {
	RequestID   string                 `json:"requestId"`
	Destination EmailChangeDestination `json:"destination"`
}
