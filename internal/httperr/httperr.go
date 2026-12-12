// Package httperr maps domain.AuthError codes to HTTP status codes. It is
// the one place that mapping lives — domain stays transport-agnostic (usable
// from Auth.Register/Auth.Login directly, with no HTTP concept at all), while
// both internal/handler and middleware need the same code->status contract
// for identical responses to identical failures.
package httperr

import (
	"maps"
	"net/http"
	"slices"
)

var byCode = map[string]int{
	"internal_error":           http.StatusInternalServerError,
	"http_disabled":            http.StatusServiceUnavailable,
	"password_work_busy":       http.StatusServiceUnavailable,
	"email_not_configured":     http.StatusInternalServerError,
	"email_failed":             http.StatusInternalServerError,
	"provider_error":           http.StatusBadGateway,
	"oauth_disabled":           http.StatusServiceUnavailable,
	"organizations_disabled":   http.StatusServiceUnavailable,
	"email_change_disabled":    http.StatusServiceUnavailable,
	"app_permissions_disabled": http.StatusServiceUnavailable,
	"org_permissions_disabled": http.StatusServiceUnavailable,
	"sign_in_method_disabled":  http.StatusServiceUnavailable,

	// Malformed requests.
	"invalid_input":           http.StatusBadRequest,
	"invalid_json":            http.StatusBadRequest,
	"invalid_email":           http.StatusBadRequest,
	"invalid_name":            http.StatusBadRequest,
	"invalid_slug":            http.StatusBadRequest,
	"invalid_role":            http.StatusBadRequest,
	"invalid_org_role":        http.StatusBadRequest,
	"invalid_permission_key":  http.StatusBadRequest,
	"invalid_session_context": http.StatusBadRequest,
	"name_required":           http.StatusBadRequest,
	"route_not_found":         http.StatusNotFound,
	"method_not_allowed":      http.StatusMethodNotAllowed,

	// Authentication and browser protection.
	"unauthorized":              http.StatusUnauthorized,
	"credentials_invalid":       http.StatusUnauthorized,
	"user_banned":               http.StatusForbidden,
	"email_not_verified":        http.StatusForbidden,
	"forbidden":                 http.StatusForbidden,
	"rate_limit_exceeded":       http.StatusTooManyRequests,
	"rate_limit_unavailable":    http.StatusServiceUnavailable,
	"csrf_origin_required":      http.StatusForbidden,
	"csrf_origin_denied":        http.StatusForbidden,
	"csrf_token_required":       http.StatusForbidden,
	"csrf_token_invalid":        http.StatusForbidden,
	"csrf_token_mismatch":       http.StatusForbidden,
	"session_not_found":         http.StatusNotFound,
	"session_expired":           http.StatusUnauthorized,
	"session_revoked":           http.StatusUnauthorized,
	"session_lifetime_exceeded": http.StatusUnauthorized,
	"refresh_token_required":    http.StatusUnauthorized,
	"refresh_token_invalid":     http.StatusUnauthorized,
	"refresh_token_expired":     http.StatusUnauthorized,
	"refresh_token_used":        http.StatusConflict,

	// One-time codes, in every flow.
	"code_required": http.StatusBadRequest,
	"code_invalid":  http.StatusBadRequest,
	"code_expired":  http.StatusGone,
	"code_used":     http.StatusGone,

	// Two-factor.
	"two_factor_required":         http.StatusForbidden,
	"two_factor_already_enforced": http.StatusConflict,
	"challenge_invalid":           http.StatusBadRequest,

	// Passwords and accounts.
	"password_required":        http.StatusBadRequest,
	"password_invalid":         http.StatusBadRequest,
	"password_weak":            http.StatusBadRequest,
	"password_mismatch":        http.StatusBadRequest,
	"password_not_set":         http.StatusBadRequest,
	"password_already_set":     http.StatusBadRequest,
	"password_update_conflict": http.StatusConflict,
	"email_exists":             http.StatusConflict,
	"email_already_verified":   http.StatusBadRequest,
	"email_change_unavailable": http.StatusConflict,
	"email_change_invalid":     http.StatusBadRequest,
	"email_change_expired":     http.StatusGone,
	"user_not_found":           http.StatusNotFound,
	"user_already_banned":      http.StatusBadRequest,
	"user_not_banned":          http.StatusBadRequest,
	"last_admin":               http.StatusBadRequest,
	"admin_exists":             http.StatusConflict,
	"audit_log_not_found":      http.StatusNotFound,

	// OAuth providers.
	"provider_not_found":      http.StatusNotFound,
	"provider_in_use":         http.StatusConflict,
	"provider_already_linked": http.StatusConflict,
	"provider_not_linked":     http.StatusNotFound,
	"last_sign_in_method":     http.StatusBadRequest,
	"oauth_state_invalid":     http.StatusBadRequest,
	"oauth_state_expired":     http.StatusBadRequest,
	"oauth_state_used":        http.StatusBadRequest,

	// Signup invites.
	"invite_not_found": http.StatusNotFound,
	"invite_expired":   http.StatusGone,
	"invite_used":      http.StatusGone,
	"invite_revoked":   http.StatusForbidden,
	"invite_exists":    http.StatusConflict,

	// Application permissions.
	"app_permissions_not_initialized":     http.StatusServiceUnavailable,
	"app_permissions_already_initialized": http.StatusConflict,
	"permission_not_found":                http.StatusNotFound,
	"role_not_found":                      http.StatusNotFound,
	"role_exists":                         http.StatusConflict,
	"role_in_use":                         http.StatusConflict,
	"role_protected":                      http.StatusForbidden,
	"authorization_conflict":              http.StatusConflict,
	"revision_mismatch":                   http.StatusPreconditionFailed,

	// Organizations.
	"org_not_found":                       http.StatusNotFound,
	"org_slug_exists":                     http.StatusConflict,
	"org_slug_reserved":                   http.StatusBadRequest,
	"org_member_not_found":                http.StatusNotFound,
	"org_member_exists":                   http.StatusConflict,
	"org_member_conflict":                 http.StatusConflict,
	"org_last_owner":                      http.StatusBadRequest,
	"org_limit_reached":                   http.StatusBadRequest,
	"org_member_limit_reached":            http.StatusBadRequest,
	"org_forbidden":                       http.StatusForbidden,
	"active_org_required":                 http.StatusBadRequest,
	"org_invite_expired":                  http.StatusGone,
	"org_invite_email_mismatch":           http.StatusBadRequest,
	"org_invite_role_changed":             http.StatusConflict,
	"org_permissions_not_initialized":     http.StatusServiceUnavailable,
	"org_permissions_already_initialized": http.StatusConflict,
	"org_permission_not_found":            http.StatusNotFound,
	"org_role_not_found":                  http.StatusNotFound,
	"org_role_exists":                     http.StatusConflict,
	"org_role_in_use":                     http.StatusConflict,
	"org_role_protected":                  http.StatusForbidden,
	"org_authorization_conflict":          http.StatusConflict,
}

// StatusFor returns the HTTP status the built-in handlers and middleware
// respond with for a domain.AuthError code. A code with no entry falls back
// to 500 — fail-closed, so a new error code that forgets to register here
// surfaces as a generic server error instead of a wrong 2xx/4xx.
func StatusFor(code string) int {
	if status, ok := byCode[code]; ok {
		return status
	}
	return http.StatusInternalServerError
}

// Codes returns every error code a route can return, sorted.
func Codes() []string {
	return slices.Sorted(maps.Keys(byCode))
}
