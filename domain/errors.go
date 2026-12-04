package domain

// AuthError carries a stable error code and a client-facing message.
type AuthError struct {
	Code    string `json:"error"`
	Message string `json:"message"`
}

func (e *AuthError) Error() string {
	return e.Code + ": " + e.Message
}

// Is makes errors.Is(err, domain.ErrXxx) match by Code rather than pointer
// identity. Without it, an *AuthError built inline with the same code as one
// of the sentinels below (domain.NewError("session_not_found", ...) instead
// of reusing domain.ErrSessionNotFound) would never compare equal, even
// though it represents the same error.
func (e *AuthError) Is(target error) bool {
	t, ok := target.(*AuthError)
	if !ok {
		return false
	}
	return e.Code == t.Code
}

// NewError returns an AuthError with the given code and message. Every code
// go-auth returns is declared once below, so library code uses a sentinel, or
// a sentinel's WithMessage, rather than calling NewError with a code string.
func NewError(code string, msg string) *AuthError {
	return &AuthError{Code: code, Message: msg}
}

// WithMessage returns the error with the same code and a more specific
// message, such as which field was invalid. errors.Is still matches the
// sentinel it came from, because AuthError.Is compares codes.
func (e *AuthError) WithMessage(msg string) *AuthError {
	return &AuthError{Code: e.Code, Message: msg}
}

// Error codes follow one grammar, checked by internal/httperr's tests:
//
//   - <subject>_<state>, such as session_expired, code_used or role_in_use.
//     Organization-scoped codes start with org_, so org_forbidden and
//     org_role_not_found are distinct from forbidden and role_not_found.
//   - invalid_<field> for a malformed request value: invalid_input,
//     invalid_json, invalid_email.
//   - last_<thing> for a change that would remove the last one: last_admin,
//     org_last_owner, last_sign_in_method.
//
// One meaning has one code. Every emailed or entered one-time code (email
// verification, password reset, set password, account deletion, two-factor)
// fails with the same code_* errors; the caller already knows which flow it
// called.

// ErrInternal and the following values are reusable API errors.
var (
	ErrHTTPDisabled           = NewError("http_disabled", "Browser HTTP transport is disabled")
	ErrPasswordWorkBusy       = NewError("password_work_busy", "Password processing is busy; try again later")
	ErrEmailChangeUnavailable = NewError("email_change_unavailable", "This email change is unavailable")
	ErrEmailChangeInvalid     = NewError("email_change_invalid", "Invalid email change request or confirmation codes")
	ErrEmailChangeExpired     = NewError("email_change_expired", "Email change request has expired")
	ErrEmailChangeDisabled    = NewError("email_change_disabled", "Email changes are disabled")
	ErrEmailFailed            = NewError("email_failed", "Failed to send email")
	ErrInvalidSessionContext  = NewError("invalid_session_context", "Invalid browser session context")
	ErrInternal               = NewError("internal_error", "Internal server error")
	// ErrInvalidInput is a request value outside what the operation accepts;
	// its WithMessage names the value.
	ErrInvalidInput = NewError("invalid_input", "Invalid input")
	// ErrInvalidJSON is a body that is not one JSON object with only the
	// route's fields.
	ErrInvalidJSON = NewError("invalid_json", "Invalid request body")
	// ErrRouteNotFound and ErrMethodNotAllowed replace ServeMux's plain-text
	// 404 and 405 under Auth.JSONErrors and Protect.
	ErrRouteNotFound    = NewError("route_not_found", "No route matches this request")
	ErrMethodNotAllowed = NewError("method_not_allowed", "This route does not accept the request method; see the Allow header")
	// ErrRateLimitUnavailable means the rate-limit store failed. Requests are
	// refused rather than let through unlimited, with 503 and Retry-After,
	// so the outage reads as a server fault and not as a client sending too
	// fast.
	ErrRateLimitUnavailable = NewError("rate_limit_unavailable", "Service temporarily unavailable")
	// ErrCSRFOriginRequired and the next four are the browser request
	// protection failures.
	ErrCSRFOriginRequired           = NewError("csrf_origin_required", "CSRF Origin or Referer header is required")
	ErrCSRFOriginDenied             = NewError("csrf_origin_denied", "Request origin is not allowed")
	ErrCSRFTokenRequired            = NewError("csrf_token_required", "CSRF cookie and X-CSRF-Token header are required. GET /auth/csrf-token and send its token in the X-CSRF-Token header.")
	ErrCSRFTokenMismatch            = NewError("csrf_token_mismatch", "X-CSRF-Token does not match the current CSRF token, which rotates on sign-in, sign-out and credential changes. Send the X-CSRF-Token value from the latest response, or GET /auth/csrf-token.")
	ErrCSRFTokenInvalid             = NewError("csrf_token_invalid", "CSRF token is invalid for this browser or session. GET /auth/csrf-token for a new one.")
	ErrAppPermissionsDisabled       = NewError("app_permissions_disabled", "Application permissions are disabled")
	ErrOrganizationsDisabled        = NewError("organizations_disabled", "Organizations are disabled")
	ErrOAuthDisabled                = NewError("oauth_disabled", "No OAuth provider is configured")
	ErrAppPermissionsNotInitialized = NewError("app_permissions_not_initialized", "Initialize application permissions first")
	ErrAppPermissionsInitialized    = NewError("app_permissions_already_initialized", "Application permissions are already initialized")
	ErrInvalidPermissionKey         = NewError("invalid_permission_key", "Invalid permission key")
	ErrAppPermissionNotFound        = NewError("permission_not_found", "Permission not found")
	ErrAppRoleNotFound              = NewError("role_not_found", "Role not found")
	ErrAppRoleExists                = NewError("role_exists", "Role slug already exists")
	ErrAppRoleInUse                 = NewError("role_in_use", "Role is assigned to accounts or configured as the default")
	ErrAppAuthorizationConflict     = NewError("authorization_conflict", "Authorization changed concurrently; refresh and retry")
	// ErrRevisionMismatch means a revision the caller sent (If-Match, or an
	// expected*Revision field) is no longer current: someone changed the role
	// or assignment since the caller read it. Reload and retry. The
	// authorization_conflict codes are for changes the caller stated no
	// revision for.
	ErrRevisionMismatch     = NewError("revision_mismatch", "This changed since you loaded it; reload and retry")
	ErrAppRoleProtected     = NewError("role_protected", "Built-in roles cannot be customized")
	ErrEmailExists          = NewError("email_exists", "An account with this email already exists")
	ErrEmailAlreadyVerified = NewError("email_already_verified", "Email is already verified")
	ErrCredentialsInvalid   = NewError("credentials_invalid", "Invalid email or password")
	ErrUserBanned           = NewError("user_banned", "This account has been banned")
	ErrUserAlreadyBanned    = NewError("user_already_banned", "User is already banned")
	ErrUserNotBanned        = NewError("user_not_banned", "User is not banned")
	ErrEmailNotVerified     = NewError("email_not_verified", "Please verify your email first")
	ErrPasswordWeak         = NewError("password_weak", "Password must be at least 8 characters")
	ErrInvalidEmail         = NewError("invalid_email", "Invalid email format")
	ErrUserNotFound         = NewError("user_not_found", "User not found")
	ErrForbidden            = NewError("forbidden", "You do not have permission")
	// ErrUnauthorized is a request that needs a signed-in user and has none.
	ErrUnauthorized = NewError("unauthorized", "Authentication required")

	// ErrCodeInvalid and the next three are the one-time code errors of every
	// flow that sends or shows a code.
	ErrCodeInvalid  = NewError("code_invalid", "The code is invalid")
	ErrCodeExpired  = NewError("code_expired", "The code has expired; request a new one")
	ErrCodeUsed     = NewError("code_used", "The code has already been used")
	ErrCodeRequired = NewError("code_required", "A code is required")

	ErrInviteNotFound       = NewError("invite_not_found", "Invite not found")
	ErrInviteExpired        = NewError("invite_expired", "This invite has expired")
	ErrInviteUsed           = NewError("invite_used", "This invite has already been used")
	ErrInviteRevoked        = NewError("invite_revoked", "This invite has been revoked")
	ErrInviteExists         = NewError("invite_exists", "A pending invite for this email already exists")
	ErrRateLimitExceeded    = NewError("rate_limit_exceeded", "Too many requests, please try again later")
	ErrSessionNotFound      = NewError("session_not_found", "Session not found")
	ErrSessionExpired       = NewError("session_expired", "Session has expired")
	ErrSessionRevoked       = NewError("session_revoked", "Session has been revoked")
	ErrRefreshTokenRequired = NewError("refresh_token_required", "No refresh token provided")
	ErrRefreshTokenInvalid  = NewError("refresh_token_invalid", "Refresh token is invalid")
	ErrRefreshTokenExpired  = NewError("refresh_token_expired", "Refresh token has expired")
	ErrRefreshTokenUsed     = NewError("refresh_token_used", "This refresh token has already been rotated — use the new one")
	// ErrSessionLifetimeExceeded reports a session past its absolute lifetime,
	// which refreshing cannot extend.
	ErrSessionLifetimeExceeded = NewError("session_lifetime_exceeded", "Session lifetime exceeded, please re-authenticate")
	ErrProviderNotFound        = NewError("provider_not_found", "Unrecognized provider")
	// ErrProviderInUse means the provider account belongs to another user;
	// ErrProviderAlreadyLinked means it is already linked to the caller.
	ErrProviderInUse         = NewError("provider_in_use", "This provider is already linked to another account")
	ErrProviderAlreadyLinked = NewError("provider_already_linked", "This provider is already linked to your account")
	ErrProviderNotLinked     = NewError("provider_not_linked", "This provider is not linked to your account")
	ErrLastSignInMethod      = NewError("last_sign_in_method", "Cannot disconnect your last usable sign-in method")
	// ErrProviderError means the OAuth provider rejected the exchange or its
	// profile could not be read; the caller cannot fix it.
	ErrProviderError          = NewError("provider_error", "Failed to authenticate with provider")
	ErrOAuthStateInvalid      = NewError("oauth_state_invalid", "Invalid or expired OAuth state")
	ErrOAuthStateExpired      = NewError("oauth_state_expired", "OAuth state token has expired")
	ErrOAuthStateUsed         = NewError("oauth_state_used", "OAuth state token already used")
	ErrPasswordRequired       = NewError("password_required", "Password is required")
	ErrPasswordInvalid        = NewError("password_invalid", "Password is incorrect")
	ErrPasswordNotSet         = NewError("password_not_set", "This account has no password")
	ErrPasswordAlreadySet     = NewError("password_already_set", "User already has a password")
	ErrPasswordMismatch       = NewError("password_mismatch", "Passwords do not match")
	ErrPasswordUpdateConflict = NewError("password_update_conflict", "Password changed concurrently; retry the operation")
	ErrOrgNotFound            = NewError("org_not_found", "Organization not found")
	ErrAuditLogNotFound       = NewError("audit_log_not_found", "Audit log entry not found")
	ErrOrgSlugExists          = NewError("org_slug_exists", "Organization slug already in use")
	ErrOrgSlugReserved        = NewError("org_slug_reserved", "Organization slug is reserved")
	ErrInvalidSlug            = NewError("invalid_slug", "Slug must be 1 to 63 lowercase letters, digits or hyphens, not starting or ending with a hyphen")
	ErrInvalidName            = NewError("invalid_name", "Organization name must be 1 to 100 characters, without control characters")
	ErrOrgMemberNotFound      = NewError("org_member_not_found", "User is not a member of this organization")
	ErrOrgMemberExists        = NewError("org_member_exists", "User is already a member of this organization")
	// ErrOrgMemberConflict reports a lost optimistic-concurrency race on a
	// membership row: it was removed or its role changed between the read
	// and the guarded write. Counters were rolled back with the write, so
	// refetching and retrying is safe.
	ErrOrgMemberConflict = NewError("org_member_conflict", "Organization membership changed concurrently; retry the operation")
	ErrOrgLastOwner      = NewError("org_last_owner", "Cannot remove or demote the last owner of an organization")
	// ErrLastAdmin reports that a change would leave zero usable
	// (non-banned) administrators. Deleting, banning and demoting an
	// administrator all return it.
	ErrLastAdmin = NewError("last_admin", "Cannot delete the last usable admin")
	// ErrAdminExists reports that SeedAdmin found an administrator already
	// and was not asked to add another.
	ErrAdminExists            = NewError("admin_exists", "An administrator already exists")
	ErrOrgLimitReached        = NewError("org_limit_reached", "Maximum organization limit reached for user")
	ErrOrgMemberLimitReached  = NewError("org_member_limit_reached", "Organization member limit reached")
	ErrOrgForbidden           = NewError("org_forbidden", "Insufficient organization permissions")
	ErrActiveOrgRequired      = NewError("active_org_required", "Select an active organization first")
	ErrOrgInviteExpired       = NewError("org_invite_expired", "Organization invite link has expired")
	ErrOrgInviteEmailMismatch = NewError("org_invite_email_mismatch", "Authenticated email does not match invite recipient")
	ErrSignInMethodDisabled   = NewError("sign_in_method_disabled", "This authentication method is not available")
	ErrEmailNotConfigured     = NewError("email_not_configured", "Email sender is not configured")
	ErrInvalidOrgRole         = NewError("invalid_org_role", "Invalid organization role")
	ErrInvalidRole            = NewError("invalid_role", "Role must be 'user' or 'admin'")
	ErrNameRequired           = NewError("name_required", "Name is required")

	ErrTwoFactorRequired        = NewError("two_factor_required", "Sign in again and complete two-factor authentication")
	ErrTwoFactorAlreadyEnforced = NewError("two_factor_already_enforced", "Two-factor authentication is required and cannot be changed")
	// ErrChallengeInvalid reports a two-factor challenge that is unknown,
	// gone, or not bound to this browser. Sign in again for a new one.
	ErrChallengeInvalid = NewError("challenge_invalid", "This sign-in challenge is invalid or has ended; sign in again")
)

// ErrOrgPermissionsDisabled and the following errors describe organization-local
// authorization failures separately from application permission failures.
var (
	ErrOrgPermissionsDisabled       = NewError("org_permissions_disabled", "Organization permissions are disabled")
	ErrOrgPermissionsNotInitialized = NewError("org_permissions_not_initialized", "Initialize organization permissions first")
	ErrOrgPermissionsInitialized    = NewError("org_permissions_already_initialized", "Organization permissions are already initialized")
	ErrOrgPermissionNotFound        = NewError("org_permission_not_found", "Organization permission not found")
	ErrOrgRoleNotFound              = NewError("org_role_not_found", "Organization role not found")
	ErrOrgRoleExists                = NewError("org_role_exists", "Organization role already exists")
	ErrOrgRoleInUse                 = NewError("org_role_in_use", "Organization role is assigned to members or invitations")
	ErrOrgRoleProtected             = NewError("org_role_protected", "Built-in organization roles cannot be changed")
	ErrOrgAuthorizationConflict     = NewError("org_authorization_conflict", "Organization authorization changed; refresh and retry")
	ErrOrgInviteRoleChanged         = NewError(
		"org_invite_role_changed",
		"Invitation role changed or is disabled; ask an authorized inviter to delete and recreate it",
	)
)
