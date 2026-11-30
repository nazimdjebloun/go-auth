// Package routes names every HTTP route go-auth mounts. Each constant is the
// route's canonical ServeMux pattern, "METHOD /path", exactly as Auth.Mount
// registers it.
//
// Use a constant wherever go-auth takes a route pattern, so a typo fails to
// compile instead of failing at startup or matching nothing:
//
//	goauth.WithRateLimit(goauth.RateLimitConfig{
//		Routes: map[string]ratelimit.Rate{
//			routes.Login: {Requests: 10, Window: time.Minute},
//		},
//		DisabledRoutes: []string{routes.Me},
//	})
//	h, ok := auth.Handler(routes.Login)
//
// The constants are untyped strings, so the pattern written out works the
// same: routes.Login and "POST /auth/login" are interchangeable.
//
// Names follow two rules. Every route under /admin/ starts with Admin, so a
// name says when the route needs an administrator. The rest of the name is
// a verb and its object, such as ListSessions or CreateOrgInvite. A route
// exists only while its feature is enabled; see the routes reference in the
// documentation.
//
// The package imports nothing, so any package can depend on it.
package routes

// Each constant is the canonical pattern of one route go-auth mounts.
//
//nolint:gosec // G101: route patterns such as "POST /auth/reset-password" are not secrets.
const (
	// Registration, login and the current account.

	Register   = "POST /auth/register" // mounted with RegistrationConfig.EmailPassword
	Login      = "POST /auth/login"
	AdminLogin = "POST /auth/admin/login"
	Logout     = "POST /auth/logout"
	Me         = "GET /auth/me"
	ChangeName = "PUT /auth/name"
	CSRFToken  = "GET /auth/csrf-token"

	// Passwords.

	ForgotPassword     = "POST /auth/forgot-password"
	ResetPassword      = "POST /auth/reset-password"
	ChangePassword     = "POST /auth/change-password"
	RequestSetPassword = "POST /auth/set-password/request"
	ConfirmSetPassword = "POST /auth/set-password/confirm"

	// Email verification.

	VerifyEmail             = "POST /auth/verify-email"
	ResendEmailVerification = "POST /auth/verify-email/resend"

	// Email change, mounted with SecurityConfig.AllowEmailChange.

	RequestEmailChange = "POST /auth/email/change/request"
	ConfirmEmailChange = "POST /auth/email/change/confirm"
	ResendEmailChange  = "POST /auth/email/change/resend"
	CancelEmailChange  = "DELETE /auth/email/change/{requestID}"

	// Account deletion.

	DeleteAccount        = "DELETE /auth/account"
	RequestDeleteAccount = "POST /auth/account/delete/request"
	ConfirmDeleteAccount = "POST /auth/account/delete/confirm"

	// Two-factor authentication.

	VerifyTwoFactor                   = "POST /auth/2fa/verify"
	ResendTwoFactor                   = "POST /auth/2fa/resend"
	EnableTwoFactor                   = "POST /auth/2fa/enable"
	DisableTwoFactor                  = "POST /auth/2fa/disable"
	RequestTwoFactorSettingsChallenge = "POST /auth/2fa/settings/challenge"

	// The caller's sessions.

	RefreshSession     = "POST /auth/refresh"
	ListSessions       = "GET /auth/sessions"
	RevokeSession      = "DELETE /auth/sessions/{sessionID}"
	RevokeManySessions = "POST /auth/sessions/revoke"
	RevokeAllSessions  = "DELETE /auth/sessions"

	// Invite signup, mounted with RegistrationConfig.InviteSignup. Both take
	// the invite code in the JSON body, which keeps it out of access logs.

	LookupInvite       = "POST /auth/invite/lookup"
	RegisterWithInvite = "POST /auth/invite/register"

	// OAuth, mounted with AuthenticationConfig.OAuth and a provider.

	ListOAuthProviders = "GET /auth/oauth/providers"
	StartOAuth         = "GET /auth/oauth/{provider}"
	OAuthCallback      = "GET /auth/oauth/{provider}/callback"
	OAuthCallbackPost  = "POST /auth/oauth/{provider}/callback"
	LinkOAuth          = "POST /auth/oauth/{provider}/link"
	UnlinkOAuth        = "POST /auth/oauth/{provider}/unlink"
	StartOAuthInvite   = "POST /auth/oauth/{provider}/invite"
	VerifyOAuthInvite  = "POST /auth/oauth/invite/verify"

	// The caller's app access, mounted with AppPermissionsConfig.Enabled.

	GetAppAccess = "GET /auth/access"

	// Organizations, mounted with OrganizationConfig.Enabled.

	CreateOrg           = "POST /auth/orgs"
	ListOrgs            = "GET /auth/orgs"
	CountOrgs           = "GET /auth/orgs/count"
	GetOrg              = "GET /auth/orgs/{orgID}"
	UpdateOrg           = "PATCH /auth/orgs/{orgID}" // updates only the fields sent
	DeleteOrg           = "DELETE /auth/orgs/{orgID}"
	LeaveOrg            = "POST /auth/orgs/{orgID}/leave"
	SetActiveOrg        = "PUT /auth/orgs/active"
	ClearActiveOrg      = "DELETE /auth/orgs/active"
	ListOrgMembers      = "GET /auth/orgs/{orgID}/members"
	CountOrgMembers     = "GET /auth/orgs/{orgID}/members/count"
	RemoveOrgMember     = "DELETE /auth/orgs/{orgID}/members/{userID}"
	UpdateOrgMemberRole = "PATCH /auth/orgs/{orgID}/members/{userID}/role"
	CreateOrgInvite     = "POST /auth/orgs/{orgID}/invites"
	ListOrgInvites      = "GET /auth/orgs/{orgID}/invites"
	CountOrgInvites     = "GET /auth/orgs/{orgID}/invites/count"
	ResendOrgInvite     = "POST /auth/orgs/{orgID}/invites/{inviteID}/resend"
	DeleteOrgInvite     = "DELETE /auth/orgs/{orgID}/invites/{inviteID}"
	AcceptOrgInvite     = "POST /auth/orgs/invites/accept"

	// Organization access, mounted with OrgPermissionsConfig.Enabled. The
	// role and permission management routes after it also need
	// OrgPermissionsConfig.EnabledManagementHTTP.

	GetOrgAccess              = "GET /auth/orgs/{orgID}/access"
	ListOrgLibraryPermissions = "GET /auth/orgs/{orgID}/authorization/library-permissions"
	ListOrgPermissions        = "GET /auth/orgs/{orgID}/authorization/permissions"
	ListOrgRoles              = "GET /auth/orgs/{orgID}/authorization/roles"
	CreateOrgRole             = "POST /auth/orgs/{orgID}/authorization/roles"
	UpdateOrgRole             = "PATCH /auth/orgs/{orgID}/authorization/roles/{roleID}"
	SetOrgRolePermissions     = "PUT /auth/orgs/{orgID}/authorization/roles/{roleID}/permissions"
	DeleteOrgRole             = "DELETE /auth/orgs/{orgID}/authorization/roles/{roleID}"
	GetOrgMemberRole          = "GET /auth/orgs/{orgID}/authorization/members/{userID}/role"
	GetOrgMemberAccess        = "GET /auth/orgs/{orgID}/authorization/members/{userID}/access"
	SetOrgMemberRole          = "PUT /auth/orgs/{orgID}/authorization/members/{userID}/role"
	InitializeOrgPermissions  = "POST /auth/orgs/{orgID}/authorization/initialize"

	// Administrator: users.

	AdminListUsers              = "GET /admin/users"
	AdminCountUsers             = "GET /admin/users/count"
	AdminCreateUser             = "POST /admin/users"
	AdminGetUser                = "GET /admin/users/{userID}"
	AdminUpdateUserRole         = "PATCH /admin/users/{userID}/role"
	AdminBanUser                = "POST /admin/users/{userID}/ban"
	AdminUnbanUser              = "POST /admin/users/{userID}/unban"
	AdminDeleteUser             = "DELETE /admin/users/{userID}"
	AdminBulkBanUsers           = "POST /admin/users/bulk/ban"
	AdminBulkUnbanUsers         = "POST /admin/users/bulk/unban"
	AdminBulkDeleteUsers        = "POST /admin/users/bulk/delete"
	AdminBulkRevokeUserSessions = "POST /admin/users/bulk/revoke-sessions"

	// Administrator: sessions.

	AdminListSessions          = "GET /admin/sessions"
	AdminCountSessions         = "GET /admin/sessions/count"
	AdminListUserSessions      = "GET /admin/users/{userID}/sessions"
	AdminRevokeUserSession     = "DELETE /admin/users/{userID}/sessions/{sessionID}"
	AdminRevokeAllUserSessions = "DELETE /admin/users/{userID}/sessions"

	// Administrator: audit logs and statistics.

	AdminListAuditLogs        = "GET /admin/audit-logs"
	AdminCountAuditLogs       = "GET /admin/audit-logs/count"
	AdminListUserAuditLogs    = "GET /admin/users/{userID}/audit-logs"
	AdminCountUserAuditLogs   = "GET /admin/users/{userID}/audit-logs/count"
	AdminGetStats             = "GET /admin/stats"
	AdminGetRegistrationTrend = "GET /admin/stats/registrations"
	AdminGetLoginActivity     = "GET /admin/stats/logins"

	// Administrator: organizations, mounted with OrganizationConfig.Enabled.

	AdminListOrgs            = "GET /admin/orgs"
	AdminCountOrgs           = "GET /admin/orgs/count"
	AdminGetOrg              = "GET /admin/orgs/{orgID}"
	AdminDeleteOrg           = "DELETE /admin/orgs/{orgID}"
	AdminListOrgMembers      = "GET /admin/orgs/{orgID}/members"
	AdminCountOrgMembers     = "GET /admin/orgs/{orgID}/members/count"
	AdminAddOrgMember        = "POST /admin/orgs/{orgID}/members"
	AdminRemoveOrgMember     = "DELETE /admin/orgs/{orgID}/members/{userID}"
	AdminUpdateOrgMemberRole = "PATCH /admin/orgs/{orgID}/members/{userID}/role"
	AdminListUserOrgs        = "GET /admin/users/{userID}/orgs"
	AdminCountUserOrgs       = "GET /admin/users/{userID}/orgs/count"

	// Administrator: invites, mounted with RegistrationConfig.InviteSignup.

	AdminCreateInvite      = "POST /admin/invites"
	AdminListInvites       = "GET /admin/invites"
	AdminCountInvites      = "GET /admin/invites/count"
	AdminRevokeInvite      = "POST /admin/invites/{inviteID}/revoke" // keeps the row, marked revoked
	AdminResendInvite      = "POST /admin/invites/{inviteID}/resend"
	AdminDeleteInvite      = "POST /admin/invites/{inviteID}/delete" // removes the row
	AdminBulkSendInvites   = "POST /admin/invites/bulk/send"
	AdminBulkResendInvites = "POST /admin/invites/bulk/resend"
	AdminBulkRevokeInvites = "POST /admin/invites/bulk/revoke"
	AdminBulkDeleteInvites = "POST /admin/invites/bulk/delete"

	// Administrator: app roles and permissions, mounted with
	// AppPermissionsConfig.EnabledManagementHTTP.

	AdminListAppLibraryPermissions = "GET /admin/authorization/library-permissions"
	AdminListAppPermissions        = "GET /admin/authorization/permissions"
	AdminListAppRoles              = "GET /admin/authorization/roles"
	AdminCreateAppRole             = "POST /admin/authorization/roles"
	AdminUpdateAppRole             = "PATCH /admin/authorization/roles/{roleID}"
	AdminSetAppRolePermissions     = "PUT /admin/authorization/roles/{roleID}/permissions"
	AdminDeleteAppRole             = "DELETE /admin/authorization/roles/{roleID}"
	AdminGetAppUserRole            = "GET /admin/authorization/users/{userID}/role"
	AdminGetAppUserAccess          = "GET /admin/authorization/users/{userID}/access"
	AdminSetAppUserRole            = "PUT /admin/authorization/users/{userID}/role"
)
