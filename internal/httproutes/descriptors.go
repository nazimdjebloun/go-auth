package httproutes

import (
	"net/http"
	"reflect"
	"strings"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/httpapi"
	"github.com/nazimdjebloun/go-auth/internal/handler"
	"github.com/nazimdjebloun/go-auth/routes"
)

// Route describes one built-in route: what mounts it, who may call it and
// which handler serves it. Build derives the route's middleware from these
// fields, so the description and the behaviour cannot drift apart.
type Route struct {
	Pattern string
	// Name identifies the operation in the OpenAPI document and the client
	// SDK, as dot-separated groups and a verb, such as "orgs.members.list".
	Name string
	// Request is the JSON body type, Query the query parameter type and
	// Response the JSON body of a success. A nil type is none.
	Request, Query, Response reflect.Type
	// Form marks a Request sent as an application/x-www-form-urlencoded body
	// that may carry fields beyond the type's own, as OAuth providers send.
	Form bool
	// Status is the success status; zero is 200.
	Status int
	// IfMatch marks a route that requires the revision the caller last read
	// in an If-Match header.
	IfMatch bool
	// Feature is the configuration switch that mounts the route.
	Feature Feature
	Auth    Auth
	// Permission is the check after authentication; the zero value is none.
	Permission Permission
	// CSRFExempt skips the CSRF check on a route with an unsafe method. Only
	// the OAuth form_post callback has it: the provider posts it, and the
	// OAuth state proves the request.
	CSRFExempt bool
	// IssuesCSRFToken marks the route that hands out CSRF tokens. It runs the
	// token middleware without checking a token.
	IssuesCSRFToken bool
	// NoRateLimit leaves the route without a limiter.
	NoRateLimit bool

	handle func(*handler.Handler, http.ResponseWriter, *http.Request)
	oauth  func(*handler.OAuthHandlers, http.ResponseWriter, *http.Request)
	// optional wraps the signed-in handler of an AuthOptional route in the
	// handler that serves the signed-out case.
	optional func(*handler.Handler, http.Handler) http.Handler
}

// RateLimited reports whether the route runs behind the rate limiter.
func (r Route) RateLimited() bool { return !r.NoRateLimit }

// CSRFChecked reports whether the route requires a CSRF token: every route
// with an unsafe method that is not exempt.
func (r Route) CSRFChecked() bool {
	method, _, _ := strings.Cut(r.Pattern, " ")
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return !r.CSRFExempt
}

// Feature names a configuration switch that mounts a group of routes.
type Feature uint8

// The features, one for each Features field.
const (
	Always Feature = iota
	FeatureEmailChange
	FeatureOrgPermissions
	FeatureOrgPermissionManagement
	FeatureAppPermissions
	FeatureAppPermissionManagement
	FeatureEmailRegistration
	FeatureInvite
	FeatureOAuth
	FeatureOrganizations
)

// String names the feature in the OpenAPI document: the configuration it
// stands for.
func (f Feature) String() string {
	switch f {
	case Always:
		return "always"
	case FeatureEmailChange:
		return "emailChange"
	case FeatureOrgPermissions:
		return "orgPermissions"
	case FeatureOrgPermissionManagement:
		return "orgPermissionManagement"
	case FeatureAppPermissions:
		return "appPermissions"
	case FeatureAppPermissionManagement:
		return "appPermissionManagement"
	case FeatureEmailRegistration:
		return "emailRegistration"
	case FeatureInvite:
		return "inviteSignup"
	case FeatureOAuth:
		return "oauth"
	case FeatureOrganizations:
		return "organizations"
	}
	return "unknown"
}

func (f Features) enabled(feature Feature) bool {
	switch feature {
	case Always:
		return true
	case FeatureEmailChange:
		return f.EmailChange
	case FeatureOrgPermissions:
		return f.OrgPermissions
	case FeatureOrgPermissionManagement:
		return f.OrgPermissionManagement
	case FeatureAppPermissions:
		return f.AppPermissions
	case FeatureAppPermissionManagement:
		return f.AppPermissionManagement
	case FeatureEmailRegistration:
		return f.EmailRegistration
	case FeatureInvite:
		return f.Invite
	case FeatureOAuth:
		return f.OAuth
	case FeatureOrganizations:
		return f.Organizations
	}
	return false
}

// Auth is the credential a route requires.
type Auth uint8

const (
	// AuthNone serves anyone.
	AuthNone Auth = iota
	// AuthOptional serves anyone; the handler requires a session, which may
	// be unverified, for the signed-in case.
	AuthOptional
	// AuthPending requires a session whose email may still be unverified.
	AuthPending
	// AuthSession requires a session of a verified account.
	AuthSession
)

// String names the credential in the OpenAPI document.
func (a Auth) String() string {
	switch a {
	case AuthNone:
		return "none"
	case AuthOptional:
		return "optional"
	case AuthPending:
		return "pending"
	case AuthSession:
		return "session"
	}
	return "unknown"
}

// Scope is what a permission is checked against.
type Scope uint8

// The scopes. NoScope is a route without a permission check.
const (
	NoScope Scope = iota
	// AppScope checks the caller's application role.
	AppScope
	// OrgScope requires membership of the {orgID} organization, then checks
	// the caller's role in it.
	OrgScope
)

// String names the scope in the OpenAPI document.
func (s Scope) String() string {
	switch s {
	case NoScope:
		return "none"
	case AppScope:
		return "app"
	case OrgScope:
		return "org"
	}
	return "unknown"
}

// OrgRole is the coarse organization role an organization operation
// requires when organization permissions are off.
type OrgRole uint8

// The coarse organization roles, least privileged first.
const (
	OrgMember OrgRole = iota
	OrgAdmin
	OrgOwner
)

// String is the role's name, as domain.OrgRole spells it.
func (r OrgRole) String() string {
	switch r {
	case OrgMember:
		return "member"
	case OrgAdmin:
		return "admin"
	case OrgOwner:
		return "owner"
	}
	return "unknown"
}

// Permission is the authorization check of a route. An empty Key is the
// coarse check alone: a full-access administrator in AppScope, membership in
// OrgScope.
type Permission struct {
	Scope Scope
	Key   string
	// Fallback is the organization role required instead of Key when
	// organization permissions are off.
	Fallback OrgRole
}

var (
	appAdmin      = Permission{Scope: AppScope}
	orgMembership = Permission{Scope: OrgScope}
)

func app(key string) Permission { return Permission{Scope: AppScope, Key: key} }

func org(key string, fallback OrgRole) Permission {
	return Permission{Scope: OrgScope, Key: key, Fallback: fallback}
}

type (
	h = handler.Handler
	o = handler.OAuthHandlers
)

func typeOf[T any]() reflect.Type { return reflect.TypeFor[T]() }

// table lists every built-in route.
var table = []Route{
	// Sign-in, the current account and its sessions.
	{Pattern: routes.Login, Name: "signIn.email", Request: typeOf[httpapi.LoginRequest](), Response: typeOf[httpapi.AuthenticationResponse](), handle: (*h).Login},
	{Pattern: routes.AdminLogin, Name: "admin.signIn.email", Request: typeOf[httpapi.LoginRequest](), Response: typeOf[httpapi.AuthenticationResponse](), handle: (*h).AdminLogin},
	{Pattern: routes.ForgotPassword, Name: "password.forgot", Request: typeOf[httpapi.ForgotPasswordRequest](), Response: typeOf[httpapi.MessageResponse](), handle: (*h).ForgotPassword},
	{Pattern: routes.ResetPassword, Name: "password.reset", Request: typeOf[httpapi.ResetPasswordRequest](), Response: typeOf[httpapi.MessageResponse](), handle: (*h).ResetPassword},
	{Pattern: routes.VerifyEmail, Name: "email.verify", Request: typeOf[httpapi.VerifyEmailRequest](), Response: typeOf[httpapi.AuthenticationResponse](), handle: (*h).VerifyEmail},
	{Pattern: routes.RequestTwoFactorSettingsChallenge, Name: "twoFactor.requestChallenge", Request: typeOf[httpapi.TwoFactorSettingsChallengeRequest](), Response: typeOf[httpapi.TwoFactorChallengeResponse](), Auth: AuthSession, handle: (*h).RequestTwoFactorSettingsChallenge},
	{Pattern: routes.VerifyTwoFactor, Name: "twoFactor.verify", Request: typeOf[httpapi.VerifyTwoFactorRequest](), Response: typeOf[httpapi.AuthenticationResponse](), handle: (*h).VerifyTwoFactor},
	{Pattern: routes.ResendTwoFactor, Name: "twoFactor.resend", Request: typeOf[httpapi.ResendTwoFactorRequest](), Response: typeOf[httpapi.AuthenticationResponse](), handle: (*h).ResendTwoFactor},
	{Pattern: routes.EnableTwoFactor, Name: "twoFactor.enable", Request: typeOf[httpapi.EnableTwoFactorRequest](), Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, handle: (*h).Enable2FA},
	{Pattern: routes.DisableTwoFactor, Name: "twoFactor.disable", Request: typeOf[httpapi.DisableTwoFactorRequest](), Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, handle: (*h).Disable2FA},
	{Pattern: routes.Logout, Name: "signOut", Response: typeOf[httpapi.AuthenticationResponse](), Auth: AuthPending, handle: (*h).Logout},
	{Pattern: routes.Me, Name: "getSession", Response: typeOf[httpapi.MeResponse](), Auth: AuthPending, handle: (*h).GetMe},
	{Pattern: routes.CSRFToken, Name: "csrf.token", Response: typeOf[httpapi.CSRFTokenResponse](), IssuesCSRFToken: true, NoRateLimit: true, handle: (*h).GetCSRFToken},
	{Pattern: routes.ChangeName, Name: "account.changeName", Request: typeOf[httpapi.ChangeNameRequest](), Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, handle: (*h).ChangeName},
	{Pattern: routes.ListSessions, Name: "sessions.list", Query: typeOf[httpapi.ListSessionsQuery](), Response: typeOf[httpapi.SessionListResponse](), Auth: AuthSession, handle: (*h).ListSessions},
	{Pattern: routes.RevokeSession, Name: "sessions.revoke", Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, handle: (*h).RevokeSession},
	{Pattern: routes.RevokeManySessions, Name: "sessions.revokeMany", Request: typeOf[httpapi.RevokeSessionsRequest](), Response: typeOf[httpapi.RevokeSessionsResponse](), Auth: AuthSession, handle: (*h).RevokeManySessions},
	{Pattern: routes.RevokeAllSessions, Name: "sessions.revokeOthers", Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, handle: (*h).RevokeAllSessions},
	{Pattern: routes.ChangePassword, Name: "password.change", Request: typeOf[httpapi.ChangePasswordRequest](), Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, handle: (*h).ChangePassword},
	{Pattern: routes.RequestSetPassword, Name: "password.requestSet", Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, handle: (*h).SetPasswordRequest},
	{Pattern: routes.ConfirmSetPassword, Name: "password.confirmSet", Request: typeOf[httpapi.ConfirmSetPasswordRequest](), Response: typeOf[httpapi.MessageResponse](), handle: (*h).SetPasswordConfirm},
	{Pattern: routes.DeleteAccount, Name: "account.delete", Request: typeOf[httpapi.DeleteAccountRequest](), Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, handle: (*h).DeleteAccount},
	{Pattern: routes.RequestDeleteAccount, Name: "account.requestDeletion", Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, handle: (*h).RequestDeleteAccount},
	{Pattern: routes.ConfirmDeleteAccount, Name: "account.confirmDeletion", Request: typeOf[httpapi.ConfirmDeleteAccountRequest](), Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, handle: (*h).ConfirmDeleteAccount},
	// Signed out, the body names the address; signed in, the session does.
	{Pattern: routes.ResendEmailVerification, Name: "email.resendVerification", Request: typeOf[httpapi.ResendVerificationRequest](), Response: typeOf[httpapi.ResendVerificationResponse](), Auth: AuthOptional, handle: (*h).ResendVerificationToAccount, optional: (*h).ResendVerification},
	{Pattern: routes.RefreshSession, Name: "sessions.refresh", Response: typeOf[httpapi.AuthenticationResponse](), handle: (*h).RefreshToken},

	// Administration.
	{Pattern: routes.AdminListUsers, Name: "admin.users.list", Query: typeOf[httpapi.ListUsersQuery](), Response: typeOf[api.AdminListUsersResult](), Auth: AuthSession, Permission: app("goauth.app.users.read"), handle: (*h).ListUsers},
	{Pattern: routes.AdminCountUsers, Name: "admin.users.count", Query: typeOf[httpapi.CountUsersQuery](), Response: typeOf[httpapi.CountResponse](), Auth: AuthSession, Permission: app("goauth.app.users.read"), handle: (*h).CountUsers},
	{Pattern: routes.AdminGetUser, Name: "admin.users.get", Response: typeOf[api.AdminUserDetail](), Auth: AuthSession, Permission: app("goauth.app.users.read"), handle: (*h).GetUserDetail},
	{Pattern: routes.AdminUpdateUserRole, Name: "admin.users.setFixedRole", Request: typeOf[httpapi.UpdateUserRoleRequest](), Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, Permission: app("goauth.app.roles.assign"), handle: (*h).UpdateUserRole},
	{Pattern: routes.AdminBanUser, Name: "admin.users.ban", Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, Permission: app("goauth.app.users.ban"), handle: (*h).BanUser},
	{Pattern: routes.AdminUnbanUser, Name: "admin.users.unban", Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, Permission: app("goauth.app.users.unban"), handle: (*h).UnbanUser},
	{Pattern: routes.AdminDeleteUser, Name: "admin.users.delete", Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, Permission: app("goauth.app.users.delete"), handle: (*h).DeleteUser},
	{Pattern: routes.AdminCreateUser, Name: "admin.users.create", Request: typeOf[httpapi.CreateUserRequest](), Response: typeOf[domain.User](), Status: http.StatusCreated, Auth: AuthSession, Permission: app("goauth.app.users.create"), handle: (*h).AdminCreateUser},
	{Pattern: routes.AdminListUserSessions, Name: "admin.users.sessions.list", Query: typeOf[httpapi.ListSessionsQuery](), Response: typeOf[httpapi.SessionListResponse](), Auth: AuthSession, Permission: app("goauth.app.sessions.read"), handle: (*h).AdminListUserSessions},
	{Pattern: routes.AdminRevokeUserSession, Name: "admin.users.sessions.revoke", Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, Permission: app("goauth.app.sessions.revoke"), handle: (*h).AdminRevokeUserSession},
	{Pattern: routes.AdminRevokeAllUserSessions, Name: "admin.users.sessions.revokeAll", Response: typeOf[httpapi.MessageResponse](), Auth: AuthSession, Permission: app("goauth.app.sessions.revoke"), handle: (*h).RevokeUserSessions},
	{Pattern: routes.AdminListAuditLogs, Name: "admin.auditLogs.list", Query: typeOf[httpapi.ListAuditLogsQuery](), Response: typeOf[api.AdminListAuditLogsResult](), Auth: AuthSession, Permission: app("goauth.app.audit.read"), handle: (*h).AdminListAuditLogs},
	{Pattern: routes.AdminCountAuditLogs, Name: "admin.auditLogs.count", Query: typeOf[httpapi.CountAuditLogsQuery](), Response: typeOf[httpapi.CountResponse](), Auth: AuthSession, Permission: app("goauth.app.audit.read"), handle: (*h).AdminCountAuditLogs},
	{Pattern: routes.AdminListUserAuditLogs, Name: "admin.users.auditLogs.list", Query: typeOf[httpapi.ListUserAuditLogsQuery](), Response: typeOf[api.AdminListAuditLogsResult](), Auth: AuthSession, Permission: app("goauth.app.audit.read"), handle: (*h).AdminListUserAuditLogs},
	{Pattern: routes.AdminCountUserAuditLogs, Name: "admin.users.auditLogs.count", Query: typeOf[httpapi.CountUserAuditLogsQuery](), Response: typeOf[httpapi.CountResponse](), Auth: AuthSession, Permission: app("goauth.app.audit.read"), handle: (*h).AdminCountUserAuditLogs},
	{Pattern: routes.AdminGetStats, Name: "admin.stats.get", Response: typeOf[api.AdminStats](), Auth: AuthSession, Permission: app("goauth.app.stats.read"), handle: (*h).GetAdminStats},
	{Pattern: routes.AdminGetRegistrationTrend, Name: "admin.stats.registrations", Query: typeOf[httpapi.StatsRangeQuery](), Response: typeOf[httpapi.RegistrationTrendResponse](), Auth: AuthSession, Permission: app("goauth.app.stats.read"), handle: (*h).GetRegistrationTrend},
	{Pattern: routes.AdminGetLoginActivity, Name: "admin.stats.logins", Query: typeOf[httpapi.LoginActivityQuery](), Response: typeOf[httpapi.LoginActivityResponse](), Auth: AuthSession, Permission: app("goauth.app.stats.read"), handle: (*h).GetLoginActivity},
	{Pattern: routes.AdminListSessions, Name: "admin.sessions.list", Query: typeOf[httpapi.AdminListSessionsQuery](), Response: typeOf[api.AdminListSessionsResult](), Auth: AuthSession, Permission: app("goauth.app.sessions.read"), handle: (*h).AdminListSessions},
	{Pattern: routes.AdminCountSessions, Name: "admin.sessions.count", Query: typeOf[httpapi.AdminCountSessionsQuery](), Response: typeOf[httpapi.CountResponse](), Auth: AuthSession, Permission: app("goauth.app.sessions.read"), handle: (*h).AdminCountSessions},
	{Pattern: routes.AdminBulkBanUsers, Name: "admin.users.bulkBan", Request: typeOf[httpapi.BulkUserIDsRequest](), Response: typeOf[api.BulkUserActionResult](), Auth: AuthSession, Permission: app("goauth.app.users.ban"), handle: (*h).BulkBanUsers},
	{Pattern: routes.AdminBulkUnbanUsers, Name: "admin.users.bulkUnban", Request: typeOf[httpapi.BulkUserIDsRequest](), Response: typeOf[api.BulkUserActionResult](), Auth: AuthSession, Permission: app("goauth.app.users.unban"), handle: (*h).BulkUnbanUsers},
	{Pattern: routes.AdminBulkDeleteUsers, Name: "admin.users.bulkDelete", Request: typeOf[httpapi.BulkUserIDsRequest](), Response: typeOf[api.BulkUserActionResult](), Auth: AuthSession, Permission: app("goauth.app.users.delete"), handle: (*h).BulkDeleteUsers},
	{Pattern: routes.AdminBulkRevokeUserSessions, Name: "admin.users.bulkRevokeSessions", Request: typeOf[httpapi.BulkUserIDsRequest](), Response: typeOf[api.BulkUserActionResult](), Auth: AuthSession, Permission: app("goauth.app.sessions.revoke"), handle: (*h).BulkRevokeUserSessions},

	// Email change.
	{Pattern: routes.RequestEmailChange, Name: "email.change.request", Request: typeOf[httpapi.RequestEmailChangeRequest](), Response: typeOf[api.EmailChangeResult](), Feature: FeatureEmailChange, Auth: AuthSession, handle: (*h).RequestEmailChange},
	{Pattern: routes.ConfirmEmailChange, Name: "email.change.confirm", Request: typeOf[httpapi.ConfirmEmailChangeRequest](), Response: typeOf[httpapi.AuthenticationResponse](), Feature: FeatureEmailChange, Auth: AuthSession, handle: (*h).ConfirmEmailChange},
	{Pattern: routes.ResendEmailChange, Name: "email.change.resend", Request: typeOf[httpapi.ResendEmailChangeRequest](), Response: typeOf[api.EmailChangeResult](), Feature: FeatureEmailChange, Auth: AuthSession, handle: (*h).ResendEmailChange},
	{Pattern: routes.CancelEmailChange, Name: "email.change.cancel", Status: http.StatusNoContent, Feature: FeatureEmailChange, Auth: AuthSession, handle: (*h).CancelEmailChange},

	// Application permissions.
	{Pattern: routes.GetAppAccess, Name: "access.get", Response: typeOf[api.AppAccess](), Feature: FeatureAppPermissions, Auth: AuthSession, handle: (*h).AppAccess},
	{Pattern: routes.AdminListAppLibraryPermissions, Name: "admin.permissions.library", Response: typeOf[httpapi.AppLibraryPermissionsResponse](), Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: appAdmin, handle: (*h).AppLibraryPermissions},
	{Pattern: routes.AdminListAppPermissions, Name: "admin.permissions.list", Query: typeOf[httpapi.Page](), Response: typeOf[httpapi.AppPermissionListResponse](), Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.permissions.read"), handle: (*h).ListAppPermissions},
	{Pattern: routes.AdminListAppRoles, Name: "admin.roles.list", Query: typeOf[httpapi.Page](), Response: typeOf[httpapi.AppRoleListResponse](), Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.read"), handle: (*h).ListAppRoles},
	{Pattern: routes.AdminCreateAppRole, Name: "admin.roles.create", Request: typeOf[httpapi.CreateRoleRequest](), Response: typeOf[domain.AppRole](), Status: http.StatusCreated, Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.create"), handle: (*h).CreateAppRole},
	{Pattern: routes.AdminUpdateAppRole, Name: "admin.roles.update", Request: typeOf[httpapi.UpdateRoleRequest](), Response: typeOf[domain.AppRole](), IfMatch: true, Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.update"), handle: (*h).UpdateAppRole},
	{Pattern: routes.AdminSetAppRolePermissions, Name: "admin.roles.setPermissions", Request: typeOf[httpapi.SetRolePermissionsRequest](), Response: typeOf[domain.AppRole](), IfMatch: true, Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.update"), handle: (*h).SetAppRolePermissions},
	{Pattern: routes.AdminDeleteAppRole, Name: "admin.roles.delete", Status: http.StatusNoContent, IfMatch: true, Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.delete"), handle: (*h).DeleteAppRole},
	{Pattern: routes.AdminGetAppUserRole, Name: "admin.users.getRole", Response: typeOf[api.AppUserRoleResult](), Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.read"), handle: (*h).GetAppUserRole},
	{Pattern: routes.AdminGetAppUserAccess, Name: "admin.users.getAccess", Response: typeOf[api.AppAccess](), Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.read"), handle: (*h).GetAppUserAccess},
	{Pattern: routes.AdminSetAppUserRole, Name: "admin.users.setRole", Request: typeOf[httpapi.AssignRoleRequest](), Response: typeOf[api.AppUserRoleResult](), Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.assign"), handle: (*h).SetAppUserRole},

	// Organization permissions.
	{Pattern: routes.GetOrgAccess, Name: "orgs.getAccess", Response: typeOf[api.OrgAccess](), Feature: FeatureOrgPermissions, Auth: AuthSession, handle: (*h).OrgAccess},
	{Pattern: routes.InitializeOrgPermissions, Name: "orgs.permissions.initialize", Status: http.StatusNoContent, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: orgMembership, handle: (*h).InitializeOrgPermissions},
	{Pattern: routes.ListOrgLibraryPermissions, Name: "orgs.permissions.library", Response: typeOf[httpapi.OrgLibraryPermissionsResponse](), Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: orgMembership, handle: (*h).OrgLibraryPermissions},
	{Pattern: routes.ListOrgPermissions, Name: "orgs.permissions.list", Query: typeOf[httpapi.Page](), Response: typeOf[httpapi.OrgPermissionListResponse](), Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.permissions.read", OrgMember), handle: (*h).ListOrgPermissions},
	{Pattern: routes.ListOrgRoles, Name: "orgs.roles.list", Query: typeOf[httpapi.Page](), Response: typeOf[httpapi.OrgRoleListResponse](), Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.read", OrgMember), handle: (*h).ListOrgRoles},
	{Pattern: routes.CreateOrgRole, Name: "orgs.roles.create", Request: typeOf[httpapi.CreateRoleRequest](), Response: typeOf[domain.OrgPermissionRole](), Status: http.StatusCreated, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.create", OrgMember), handle: (*h).CreateOrgRole},
	{Pattern: routes.UpdateOrgRole, Name: "orgs.roles.update", Request: typeOf[httpapi.UpdateRoleRequest](), Response: typeOf[domain.OrgPermissionRole](), IfMatch: true, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.update", OrgMember), handle: (*h).UpdateOrgRole},
	{Pattern: routes.SetOrgRolePermissions, Name: "orgs.roles.setPermissions", Request: typeOf[httpapi.SetRolePermissionsRequest](), Response: typeOf[domain.OrgPermissionRole](), IfMatch: true, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.update", OrgMember), handle: (*h).SetOrgRolePermissions},
	{Pattern: routes.DeleteOrgRole, Name: "orgs.roles.delete", Status: http.StatusNoContent, IfMatch: true, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.delete", OrgMember), handle: (*h).DeleteOrgRole},
	{Pattern: routes.GetOrgMemberRole, Name: "orgs.members.getRole", Response: typeOf[api.OrgMemberRoleResult](), Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.read", OrgMember), handle: (*h).GetOrgMemberRole},
	{Pattern: routes.GetOrgMemberAccess, Name: "orgs.members.getAccess", Response: typeOf[api.OrgAccess](), Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.read", OrgMember), handle: (*h).GetOrgMemberAccess},
	{Pattern: routes.SetOrgMemberRole, Name: "orgs.members.setRole", Request: typeOf[httpapi.AssignRoleRequest](), Response: typeOf[api.OrgMemberRoleResult](), Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.assign", OrgMember), handle: (*h).SetOrgMemberRole},

	// Registration and invitations.
	{Pattern: routes.Register, Name: "signUp.email", Request: typeOf[httpapi.RegisterRequest](), Response: typeOf[httpapi.AuthenticationResponse](), Status: http.StatusCreated, Feature: FeatureEmailRegistration, handle: (*h).Register},
	{Pattern: routes.LookupInvite, Name: "invites.lookup", Request: typeOf[httpapi.LookupInviteRequest](), Response: typeOf[httpapi.InviteLookupResponse](), Feature: FeatureInvite, handle: (*h).LookupInvite},
	{Pattern: routes.RegisterWithInvite, Name: "invites.signUp", Request: typeOf[httpapi.RegisterWithInviteRequest](), Response: typeOf[httpapi.AuthenticationResponse](), Status: http.StatusCreated, Feature: FeatureInvite, handle: (*h).InviteRegister},
	{Pattern: routes.AdminCreateInvite, Name: "admin.invites.create", Request: typeOf[httpapi.CreateInviteRequest](), Response: typeOf[domain.Invite](), Status: http.StatusCreated, Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.create"), handle: (*h).CreateInvite},
	{Pattern: routes.AdminListInvites, Name: "admin.invites.list", Query: typeOf[httpapi.ListInvitesQuery](), Response: typeOf[httpapi.InviteListResponse](), Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.read"), handle: (*h).ListInvites},
	{Pattern: routes.AdminCountInvites, Name: "admin.invites.count", Query: typeOf[httpapi.CountInvitesQuery](), Response: typeOf[httpapi.CountResponse](), Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.read"), handle: (*h).CountInvites},
	{Pattern: routes.AdminRevokeInvite, Name: "admin.invites.revoke", Response: typeOf[httpapi.MessageResponse](), Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.revoke"), handle: (*h).RevokeInvite},
	{Pattern: routes.AdminResendInvite, Name: "admin.invites.resend", Response: typeOf[httpapi.MessageResponse](), Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.resend"), handle: (*h).ResendInvite},
	{Pattern: routes.AdminDeleteInvite, Name: "admin.invites.delete", Response: typeOf[httpapi.MessageResponse](), Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.delete"), handle: (*h).HardDeleteInvite},
	{Pattern: routes.AdminBulkSendInvites, Name: "admin.invites.bulkSend", Request: typeOf[httpapi.BulkSendInvitesRequest](), Response: typeOf[api.BulkInviteResult](), Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.create"), handle: (*h).BulkSendInvites},
	{Pattern: routes.AdminBulkResendInvites, Name: "admin.invites.bulkResend", Request: typeOf[httpapi.BulkInviteIDsRequest](), Response: typeOf[api.BulkInviteResult](), Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.resend"), handle: (*h).BulkResendInvites},
	{Pattern: routes.AdminBulkRevokeInvites, Name: "admin.invites.bulkRevoke", Request: typeOf[httpapi.BulkInviteIDsRequest](), Response: typeOf[api.BulkInviteResult](), Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.revoke"), handle: (*h).BulkRevokeInvites},
	{Pattern: routes.AdminBulkDeleteInvites, Name: "admin.invites.bulkDelete", Request: typeOf[httpapi.BulkInviteIDsRequest](), Response: typeOf[api.BulkInviteResult](), Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.delete"), handle: (*h).BulkDeleteInvites},

	// OAuth.
	{Pattern: routes.StartOAuthInvite, Name: "oauth.inviteUrl", Request: typeOf[httpapi.StartOAuthInviteRequest](), Response: typeOf[httpapi.OAuthURLResponse](), Feature: FeatureOAuth, oauth: (*o).InitiateInvite},
	{Pattern: routes.VerifyOAuthInvite, Name: "oauth.verifyInvite", Request: typeOf[httpapi.VerifyOAuthInviteRequest](), Response: typeOf[httpapi.AuthenticationResponse](), Feature: FeatureOAuth, oauth: (*o).VerifyInviteEmail},
	{Pattern: routes.StartOAuth, Name: "oauth.authorizationUrl", Response: typeOf[httpapi.OAuthURLResponse](), Feature: FeatureOAuth, oauth: (*o).Initiate},
	{Pattern: routes.OAuthCallback, Name: "oauth.callback", Query: typeOf[httpapi.OAuthCallbackParams](), Status: http.StatusFound, Feature: FeatureOAuth, oauth: (*o).Callback},
	{Pattern: routes.OAuthCallbackPost, Name: "oauth.callbackPost", Request: typeOf[httpapi.OAuthCallbackParams](), Form: true, Status: http.StatusFound, Feature: FeatureOAuth, CSRFExempt: true, oauth: (*o).Callback},
	{Pattern: routes.LinkOAuth, Name: "oauth.linkUrl", Response: typeOf[httpapi.OAuthURLResponse](), Feature: FeatureOAuth, Auth: AuthSession, oauth: (*o).InitiateLink},
	{Pattern: routes.UnlinkOAuth, Name: "oauth.unlink", Response: typeOf[httpapi.MessageResponse](), Feature: FeatureOAuth, Auth: AuthSession, oauth: (*o).Unlink},
	{Pattern: routes.ListOAuthProviders, Name: "oauth.connected", Response: typeOf[httpapi.ConnectedProvidersResponse](), Feature: FeatureOAuth, Auth: AuthSession, oauth: (*o).ListConnected},

	// Organizations.
	{Pattern: routes.CreateOrg, Name: "orgs.create", Request: typeOf[httpapi.CreateOrgRequest](), Response: typeOf[domain.Organization](), Status: http.StatusCreated, Feature: FeatureOrganizations, Auth: AuthSession, handle: (*h).CreateOrg},
	{Pattern: routes.ListOrgs, Name: "orgs.list", Query: typeOf[httpapi.ListOrgsQuery](), Response: typeOf[api.ListUserOrgsResult](), Feature: FeatureOrganizations, Auth: AuthSession, handle: (*h).ListUserOrgs},
	{Pattern: routes.CountOrgs, Name: "orgs.count", Query: typeOf[httpapi.CountOrgsQuery](), Response: typeOf[httpapi.CountResponse](), Feature: FeatureOrganizations, Auth: AuthSession, handle: (*h).CountUserOrgs},
	{Pattern: routes.GetOrg, Name: "orgs.get", Response: typeOf[domain.Organization](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: orgMembership, handle: (*h).GetOrg},
	{Pattern: routes.UpdateOrg, Name: "orgs.update", Request: typeOf[httpapi.UpdateOrgRequest](), Response: typeOf[domain.Organization](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.organization.update", OrgAdmin), handle: (*h).UpdateOrg},
	{Pattern: routes.DeleteOrg, Name: "orgs.delete", Response: typeOf[httpapi.MessageResponse](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.organization.delete", OrgOwner), handle: (*h).DeleteOrg},
	{Pattern: routes.ListOrgMembers, Name: "orgs.members.list", Query: typeOf[httpapi.ListOrgMembersQuery](), Response: typeOf[api.ListMembersResult](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: orgMembership, handle: (*h).ListOrgMembers},
	{Pattern: routes.CountOrgMembers, Name: "orgs.members.count", Query: typeOf[httpapi.CountOrgMembersQuery](), Response: typeOf[httpapi.CountResponse](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: orgMembership, handle: (*h).CountOrgMembers},
	{Pattern: routes.RemoveOrgMember, Name: "orgs.members.remove", Response: typeOf[httpapi.MessageResponse](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.members.remove", OrgAdmin), handle: (*h).RemoveMember},
	{Pattern: routes.UpdateOrgMemberRole, Name: "orgs.members.setFixedRole", Request: typeOf[httpapi.UpdateMemberRoleRequest](), Response: typeOf[httpapi.MessageResponse](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.roles.assign", OrgAdmin), handle: (*h).UpdateMemberRole},
	{Pattern: routes.AdminListOrgs, Name: "admin.orgs.list", Query: typeOf[httpapi.AdminListOrgsQuery](), Response: typeOf[api.AdminListOrgsResult](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminListOrgs},
	{Pattern: routes.AdminCountOrgs, Name: "admin.orgs.count", Query: typeOf[httpapi.AdminCountOrgsQuery](), Response: typeOf[httpapi.CountResponse](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminCountOrgs},
	{Pattern: routes.AdminGetOrg, Name: "admin.orgs.get", Response: typeOf[domain.Organization](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminGetOrg},
	{Pattern: routes.AdminListOrgMembers, Name: "admin.orgs.members.list", Query: typeOf[httpapi.ListOrgMembersQuery](), Response: typeOf[api.AdminListOrgMembersResult](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminListOrgMembers},
	{Pattern: routes.AdminCountOrgMembers, Name: "admin.orgs.members.count", Query: typeOf[httpapi.CountOrgMembersQuery](), Response: typeOf[httpapi.CountResponse](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminCountOrgMembers},
	{Pattern: routes.AdminAddOrgMember, Name: "admin.orgs.members.add", Request: typeOf[httpapi.AddOrgMemberRequest](), Response: typeOf[httpapi.MessageResponse](), Status: http.StatusCreated, Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminAddOrgMember},
	{Pattern: routes.AdminDeleteOrg, Name: "admin.orgs.delete", Response: typeOf[httpapi.MessageResponse](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminDeleteOrg},
	{Pattern: routes.AdminRemoveOrgMember, Name: "admin.orgs.members.remove", Response: typeOf[httpapi.MessageResponse](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminRemoveOrgMember},
	{Pattern: routes.AdminUpdateOrgMemberRole, Name: "admin.orgs.members.setRole", Request: typeOf[httpapi.UpdateMemberRoleRequest](), Response: typeOf[httpapi.MessageResponse](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminUpdateOrgMemberRole},
	{Pattern: routes.AdminListUserOrgs, Name: "admin.users.orgs.list", Query: typeOf[httpapi.ListOrgsQuery](), Response: typeOf[api.ListUserOrgsResult](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminListUserOrgs},
	{Pattern: routes.AdminCountUserOrgs, Name: "admin.users.orgs.count", Query: typeOf[httpapi.CountOrgsQuery](), Response: typeOf[httpapi.CountResponse](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminCountUserOrgs},
	{Pattern: routes.LeaveOrg, Name: "orgs.leave", Response: typeOf[httpapi.MessageResponse](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: orgMembership, handle: (*h).LeaveOrg},
	{Pattern: routes.SetActiveOrg, Name: "orgs.setActive", Request: typeOf[httpapi.SetActiveOrgRequest](), Response: typeOf[httpapi.MessageResponse](), Feature: FeatureOrganizations, Auth: AuthSession, handle: (*h).SetActiveOrg},
	{Pattern: routes.ClearActiveOrg, Name: "orgs.clearActive", Response: typeOf[httpapi.MessageResponse](), Feature: FeatureOrganizations, Auth: AuthSession, handle: (*h).ClearActiveOrg},
	{Pattern: routes.CreateOrgInvite, Name: "orgs.invites.create", Request: typeOf[httpapi.CreateOrgInviteRequest](), Response: typeOf[domain.OrgInvite](), Status: http.StatusCreated, Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.invites.create", OrgAdmin), handle: (*h).CreateOrgInvite},
	{Pattern: routes.AcceptOrgInvite, Name: "orgs.invites.accept", Request: typeOf[httpapi.AcceptOrgInviteRequest](), Response: typeOf[httpapi.MessageResponse](), Feature: FeatureOrganizations, Auth: AuthSession, handle: (*h).AcceptOrgInvite},
	{Pattern: routes.ListOrgInvites, Name: "orgs.invites.list", Query: typeOf[httpapi.ListOrgInvitesQuery](), Response: typeOf[api.ListOrgInvitesResult](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.invites.read", OrgAdmin), handle: (*h).ListOrgInvites},
	{Pattern: routes.CountOrgInvites, Name: "orgs.invites.count", Query: typeOf[httpapi.CountOrgInvitesQuery](), Response: typeOf[httpapi.CountResponse](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.invites.read", OrgAdmin), handle: (*h).CountOrgInvites},
	{Pattern: routes.ResendOrgInvite, Name: "orgs.invites.resend", Response: typeOf[httpapi.MessageResponse](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.invites.resend", OrgAdmin), handle: (*h).ResendOrgInvite},
	{Pattern: routes.DeleteOrgInvite, Name: "orgs.invites.delete", Response: typeOf[httpapi.MessageResponse](), Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.invites.delete", OrgAdmin), handle: (*h).DeleteOrgInvite},
}
