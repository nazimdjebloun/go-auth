package httproutes

import (
	"net/http"
	"strings"

	"github.com/nazimdjebloun/go-auth/internal/handler"
	"github.com/nazimdjebloun/go-auth/routes"
)

// Route describes one built-in route: what mounts it, who may call it and
// which handler serves it. Build derives the route's middleware from these
// fields, so the description and the behaviour cannot drift apart.
type Route struct {
	Pattern string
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

// OrgRole is the coarse organization role an organization operation
// requires when organization permissions are off.
type OrgRole uint8

// The coarse organization roles, least privileged first.
const (
	OrgMember OrgRole = iota
	OrgAdmin
	OrgOwner
)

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

// table lists every built-in route.
var table = []Route{
	// Sign-in, the current account and its sessions.
	{Pattern: routes.Login, handle: (*h).Login},
	{Pattern: routes.AdminLogin, handle: (*h).AdminLogin},
	{Pattern: routes.ForgotPassword, handle: (*h).ForgotPassword},
	{Pattern: routes.ResetPassword, handle: (*h).ResetPassword},
	{Pattern: routes.VerifyEmail, handle: (*h).VerifyEmail},
	{Pattern: routes.RequestTwoFactorSettingsChallenge, Auth: AuthSession, handle: (*h).RequestTwoFactorSettingsChallenge},
	{Pattern: routes.VerifyTwoFactor, handle: (*h).VerifyTwoFactor},
	{Pattern: routes.ResendTwoFactor, handle: (*h).ResendTwoFactor},
	{Pattern: routes.EnableTwoFactor, Auth: AuthSession, handle: (*h).Enable2FA},
	{Pattern: routes.DisableTwoFactor, Auth: AuthSession, handle: (*h).Disable2FA},
	{Pattern: routes.Logout, Auth: AuthPending, handle: (*h).Logout},
	{Pattern: routes.Me, Auth: AuthPending, handle: (*h).GetMe},
	{Pattern: routes.CSRFToken, IssuesCSRFToken: true, NoRateLimit: true, handle: (*h).GetCSRFToken},
	{Pattern: routes.ChangeName, Auth: AuthSession, handle: (*h).ChangeName},
	{Pattern: routes.ListSessions, Auth: AuthSession, handle: (*h).ListSessions},
	{Pattern: routes.RevokeSession, Auth: AuthSession, handle: (*h).RevokeSession},
	{Pattern: routes.RevokeManySessions, Auth: AuthSession, handle: (*h).RevokeManySessions},
	{Pattern: routes.RevokeAllSessions, Auth: AuthSession, handle: (*h).RevokeAllSessions},
	{Pattern: routes.ChangePassword, Auth: AuthSession, handle: (*h).ChangePassword},
	{Pattern: routes.RequestSetPassword, Auth: AuthSession, handle: (*h).SetPasswordRequest},
	{Pattern: routes.ConfirmSetPassword, handle: (*h).SetPasswordConfirm},
	{Pattern: routes.DeleteAccount, Auth: AuthSession, handle: (*h).DeleteAccount},
	{Pattern: routes.RequestDeleteAccount, Auth: AuthSession, handle: (*h).RequestDeleteAccount},
	{Pattern: routes.ConfirmDeleteAccount, Auth: AuthSession, handle: (*h).ConfirmDeleteAccount},
	// Signed out, the body names the address; signed in, the session does.
	{Pattern: routes.ResendEmailVerification, Auth: AuthOptional, handle: (*h).ResendVerificationToAccount, optional: (*h).ResendVerification},
	{Pattern: routes.RefreshSession, handle: (*h).RefreshToken},

	// Administration.
	{Pattern: routes.AdminListUsers, Auth: AuthSession, Permission: app("goauth.app.users.read"), handle: (*h).ListUsers},
	{Pattern: routes.AdminCountUsers, Auth: AuthSession, Permission: app("goauth.app.users.read"), handle: (*h).CountUsers},
	{Pattern: routes.AdminGetUser, Auth: AuthSession, Permission: app("goauth.app.users.read"), handle: (*h).GetUserDetail},
	{Pattern: routes.AdminUpdateUserRole, Auth: AuthSession, Permission: app("goauth.app.roles.assign"), handle: (*h).UpdateUserRole},
	{Pattern: routes.AdminBanUser, Auth: AuthSession, Permission: app("goauth.app.users.ban"), handle: (*h).BanUser},
	{Pattern: routes.AdminUnbanUser, Auth: AuthSession, Permission: app("goauth.app.users.unban"), handle: (*h).UnbanUser},
	{Pattern: routes.AdminDeleteUser, Auth: AuthSession, Permission: app("goauth.app.users.delete"), handle: (*h).DeleteUser},
	{Pattern: routes.AdminCreateUser, Auth: AuthSession, Permission: app("goauth.app.users.create"), handle: (*h).AdminCreateUser},
	{Pattern: routes.AdminListUserSessions, Auth: AuthSession, Permission: app("goauth.app.sessions.read"), handle: (*h).AdminListUserSessions},
	{Pattern: routes.AdminRevokeUserSession, Auth: AuthSession, Permission: app("goauth.app.sessions.revoke"), handle: (*h).AdminRevokeUserSession},
	{Pattern: routes.AdminRevokeAllUserSessions, Auth: AuthSession, Permission: app("goauth.app.sessions.revoke"), handle: (*h).RevokeUserSessions},
	{Pattern: routes.AdminListAuditLogs, Auth: AuthSession, Permission: app("goauth.app.audit.read"), handle: (*h).AdminListAuditLogs},
	{Pattern: routes.AdminCountAuditLogs, Auth: AuthSession, Permission: app("goauth.app.audit.read"), handle: (*h).AdminCountAuditLogs},
	{Pattern: routes.AdminListUserAuditLogs, Auth: AuthSession, Permission: app("goauth.app.audit.read"), handle: (*h).AdminListUserAuditLogs},
	{Pattern: routes.AdminCountUserAuditLogs, Auth: AuthSession, Permission: app("goauth.app.audit.read"), handle: (*h).AdminCountUserAuditLogs},
	{Pattern: routes.AdminGetStats, Auth: AuthSession, Permission: app("goauth.app.stats.read"), handle: (*h).GetAdminStats},
	{Pattern: routes.AdminGetRegistrationTrend, Auth: AuthSession, Permission: app("goauth.app.stats.read"), handle: (*h).GetRegistrationTrend},
	{Pattern: routes.AdminGetLoginActivity, Auth: AuthSession, Permission: app("goauth.app.stats.read"), handle: (*h).GetLoginActivity},
	{Pattern: routes.AdminListSessions, Auth: AuthSession, Permission: app("goauth.app.sessions.read"), handle: (*h).AdminListSessions},
	{Pattern: routes.AdminCountSessions, Auth: AuthSession, Permission: app("goauth.app.sessions.read"), handle: (*h).AdminCountSessions},
	{Pattern: routes.AdminBulkBanUsers, Auth: AuthSession, Permission: app("goauth.app.users.ban"), handle: (*h).BulkBanUsers},
	{Pattern: routes.AdminBulkUnbanUsers, Auth: AuthSession, Permission: app("goauth.app.users.unban"), handle: (*h).BulkUnbanUsers},
	{Pattern: routes.AdminBulkDeleteUsers, Auth: AuthSession, Permission: app("goauth.app.users.delete"), handle: (*h).BulkDeleteUsers},
	{Pattern: routes.AdminBulkRevokeUserSessions, Auth: AuthSession, Permission: app("goauth.app.sessions.revoke"), handle: (*h).BulkRevokeUserSessions},

	// Email change.
	{Pattern: routes.RequestEmailChange, Feature: FeatureEmailChange, Auth: AuthSession, handle: (*h).RequestEmailChange},
	{Pattern: routes.ConfirmEmailChange, Feature: FeatureEmailChange, Auth: AuthSession, handle: (*h).ConfirmEmailChange},
	{Pattern: routes.ResendEmailChange, Feature: FeatureEmailChange, Auth: AuthSession, handle: (*h).ResendEmailChange},
	{Pattern: routes.CancelEmailChange, Feature: FeatureEmailChange, Auth: AuthSession, handle: (*h).CancelEmailChange},

	// Application permissions.
	{Pattern: routes.GetAppAccess, Feature: FeatureAppPermissions, Auth: AuthSession, handle: (*h).AppAccess},
	{Pattern: routes.AdminListAppLibraryPermissions, Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: appAdmin, handle: (*h).AppLibraryPermissions},
	{Pattern: routes.AdminListAppPermissions, Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.permissions.read"), handle: (*h).ListAppPermissions},
	{Pattern: routes.AdminListAppRoles, Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.read"), handle: (*h).ListAppRoles},
	{Pattern: routes.AdminCreateAppRole, Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.create"), handle: (*h).CreateAppRole},
	{Pattern: routes.AdminUpdateAppRole, Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.update"), handle: (*h).UpdateAppRole},
	{Pattern: routes.AdminSetAppRolePermissions, Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.update"), handle: (*h).SetAppRolePermissions},
	{Pattern: routes.AdminDeleteAppRole, Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.delete"), handle: (*h).DeleteAppRole},
	{Pattern: routes.AdminGetAppUserRole, Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.read"), handle: (*h).GetAppUserRole},
	{Pattern: routes.AdminGetAppUserAccess, Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.read"), handle: (*h).GetAppUserAccess},
	{Pattern: routes.AdminSetAppUserRole, Feature: FeatureAppPermissionManagement, Auth: AuthSession, Permission: app("goauth.app.roles.assign"), handle: (*h).SetAppUserRole},

	// Organization permissions.
	{Pattern: routes.GetOrgAccess, Feature: FeatureOrgPermissions, Auth: AuthSession, handle: (*h).OrgAccess},
	{Pattern: routes.InitializeOrgPermissions, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: orgMembership, handle: (*h).InitializeOrgPermissions},
	{Pattern: routes.ListOrgLibraryPermissions, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: orgMembership, handle: (*h).OrgLibraryPermissions},
	{Pattern: routes.ListOrgPermissions, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.permissions.read", OrgMember), handle: (*h).ListOrgPermissions},
	{Pattern: routes.ListOrgRoles, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.read", OrgMember), handle: (*h).ListOrgRoles},
	{Pattern: routes.CreateOrgRole, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.create", OrgMember), handle: (*h).CreateOrgRole},
	{Pattern: routes.UpdateOrgRole, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.update", OrgMember), handle: (*h).UpdateOrgRole},
	{Pattern: routes.SetOrgRolePermissions, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.update", OrgMember), handle: (*h).SetOrgRolePermissions},
	{Pattern: routes.DeleteOrgRole, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.delete", OrgMember), handle: (*h).DeleteOrgRole},
	{Pattern: routes.GetOrgMemberRole, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.read", OrgMember), handle: (*h).GetOrgMemberRole},
	{Pattern: routes.GetOrgMemberAccess, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.read", OrgMember), handle: (*h).GetOrgMemberAccess},
	{Pattern: routes.SetOrgMemberRole, Feature: FeatureOrgPermissionManagement, Auth: AuthSession, Permission: org("goauth.org.roles.assign", OrgMember), handle: (*h).SetOrgMemberRole},

	// Registration and invitations.
	{Pattern: routes.Register, Feature: FeatureEmailRegistration, handle: (*h).Register},
	{Pattern: routes.LookupInvite, Feature: FeatureInvite, handle: (*h).LookupInvite},
	{Pattern: routes.RegisterWithInvite, Feature: FeatureInvite, handle: (*h).InviteRegister},
	{Pattern: routes.AdminCreateInvite, Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.create"), handle: (*h).CreateInvite},
	{Pattern: routes.AdminListInvites, Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.read"), handle: (*h).ListInvites},
	{Pattern: routes.AdminCountInvites, Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.read"), handle: (*h).CountInvites},
	{Pattern: routes.AdminRevokeInvite, Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.revoke"), handle: (*h).RevokeInvite},
	{Pattern: routes.AdminResendInvite, Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.resend"), handle: (*h).ResendInvite},
	{Pattern: routes.AdminDeleteInvite, Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.delete"), handle: (*h).HardDeleteInvite},
	{Pattern: routes.AdminBulkSendInvites, Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.create"), handle: (*h).BulkSendInvites},
	{Pattern: routes.AdminBulkResendInvites, Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.resend"), handle: (*h).BulkResendInvites},
	{Pattern: routes.AdminBulkRevokeInvites, Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.revoke"), handle: (*h).BulkRevokeInvites},
	{Pattern: routes.AdminBulkDeleteInvites, Feature: FeatureInvite, Auth: AuthSession, Permission: app("goauth.app.invites.delete"), handle: (*h).BulkDeleteInvites},

	// OAuth.
	{Pattern: routes.StartOAuthInvite, Feature: FeatureOAuth, oauth: (*o).InitiateInvite},
	{Pattern: routes.VerifyOAuthInvite, Feature: FeatureOAuth, oauth: (*o).VerifyInviteEmail},
	{Pattern: routes.StartOAuth, Feature: FeatureOAuth, oauth: (*o).Initiate},
	{Pattern: routes.OAuthCallback, Feature: FeatureOAuth, oauth: (*o).Callback},
	{Pattern: routes.OAuthCallbackPost, Feature: FeatureOAuth, CSRFExempt: true, oauth: (*o).Callback},
	{Pattern: routes.LinkOAuth, Feature: FeatureOAuth, Auth: AuthSession, oauth: (*o).InitiateLink},
	{Pattern: routes.UnlinkOAuth, Feature: FeatureOAuth, Auth: AuthSession, oauth: (*o).Unlink},
	{Pattern: routes.ListOAuthProviders, Feature: FeatureOAuth, Auth: AuthSession, oauth: (*o).ListConnected},

	// Organizations.
	{Pattern: routes.CreateOrg, Feature: FeatureOrganizations, Auth: AuthSession, handle: (*h).CreateOrg},
	{Pattern: routes.ListOrgs, Feature: FeatureOrganizations, Auth: AuthSession, handle: (*h).ListUserOrgs},
	{Pattern: routes.CountOrgs, Feature: FeatureOrganizations, Auth: AuthSession, handle: (*h).CountUserOrgs},
	{Pattern: routes.GetOrg, Feature: FeatureOrganizations, Auth: AuthSession, Permission: orgMembership, handle: (*h).GetOrg},
	{Pattern: routes.UpdateOrg, Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.organization.update", OrgAdmin), handle: (*h).UpdateOrg},
	{Pattern: routes.DeleteOrg, Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.organization.delete", OrgOwner), handle: (*h).DeleteOrg},
	{Pattern: routes.ListOrgMembers, Feature: FeatureOrganizations, Auth: AuthSession, Permission: orgMembership, handle: (*h).ListOrgMembers},
	{Pattern: routes.CountOrgMembers, Feature: FeatureOrganizations, Auth: AuthSession, Permission: orgMembership, handle: (*h).CountOrgMembers},
	{Pattern: routes.RemoveOrgMember, Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.members.remove", OrgAdmin), handle: (*h).RemoveMember},
	{Pattern: routes.UpdateOrgMemberRole, Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.roles.assign", OrgAdmin), handle: (*h).UpdateMemberRole},
	{Pattern: routes.AdminListOrgs, Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminListOrgs},
	{Pattern: routes.AdminCountOrgs, Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminCountOrgs},
	{Pattern: routes.AdminGetOrg, Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminGetOrg},
	{Pattern: routes.AdminListOrgMembers, Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminListOrgMembers},
	{Pattern: routes.AdminCountOrgMembers, Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminCountOrgMembers},
	{Pattern: routes.AdminAddOrgMember, Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminAddOrgMember},
	{Pattern: routes.AdminDeleteOrg, Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminDeleteOrg},
	{Pattern: routes.AdminRemoveOrgMember, Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminRemoveOrgMember},
	{Pattern: routes.AdminUpdateOrgMemberRole, Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminUpdateOrgMemberRole},
	{Pattern: routes.AdminListUserOrgs, Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminListUserOrgs},
	{Pattern: routes.AdminCountUserOrgs, Feature: FeatureOrganizations, Auth: AuthSession, Permission: appAdmin, handle: (*h).AdminCountUserOrgs},
	{Pattern: routes.LeaveOrg, Feature: FeatureOrganizations, Auth: AuthSession, Permission: orgMembership, handle: (*h).LeaveOrg},
	{Pattern: routes.SetActiveOrg, Feature: FeatureOrganizations, Auth: AuthSession, handle: (*h).SetActiveOrg},
	{Pattern: routes.ClearActiveOrg, Feature: FeatureOrganizations, Auth: AuthSession, handle: (*h).ClearActiveOrg},
	{Pattern: routes.CreateOrgInvite, Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.invites.create", OrgAdmin), handle: (*h).CreateOrgInvite},
	{Pattern: routes.AcceptOrgInvite, Feature: FeatureOrganizations, Auth: AuthSession, handle: (*h).AcceptOrgInvite},
	{Pattern: routes.ListOrgInvites, Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.invites.read", OrgAdmin), handle: (*h).ListOrgInvites},
	{Pattern: routes.CountOrgInvites, Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.invites.read", OrgAdmin), handle: (*h).CountOrgInvites},
	{Pattern: routes.ResendOrgInvite, Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.invites.resend", OrgAdmin), handle: (*h).ResendOrgInvite},
	{Pattern: routes.DeleteOrgInvite, Feature: FeatureOrganizations, Auth: AuthSession, Permission: org("goauth.org.invites.delete", OrgAdmin), handle: (*h).DeleteOrgInvite},
}
