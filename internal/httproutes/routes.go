// Package httproutes assembles the built-in HTTP handlers with their route-specific middleware.
package httproutes

import (
	"net/http"

	"github.com/nazimdjebloun/go-auth/internal/handler"
	"github.com/nazimdjebloun/go-auth/routes"
)

// Entry pairs a canonical route pattern with its fully wrapped handler.
type Entry struct {
	Pattern string
	Handler http.Handler
}

// Features selects the route groups enabled by the validated configuration.
type Features struct {
	EmailChange             bool
	OrgPermissions          bool
	OrgPermissionManagement bool
	AppPermissions          bool
	AppPermissionManagement bool
	EmailRegistration       bool
	Invite                  bool
	OAuth                   bool
	Organizations           bool
}

// Middleware contains the exact wrappers used by the built-in HTTP routes.
// The order in each Build entry is outermost to innermost.
type Middleware struct {
	AuthPending                                   func(http.Handler) http.Handler
	OrgOperation                                  func(string) func(http.Handler) http.Handler
	AppOperation                                  func(string) func(http.Handler) http.Handler
	CORS, RateLimit, CSRFToken, CSRF, Auth, Admin func(http.Handler) http.Handler
	OrgMember, OrgAdmin, OrgOwner                 func(http.Handler) http.Handler
}

// Build constructs the route registry used by Mount and Handler.
// Every entry has a canonical ServeMux pattern and its full middleware chain.
func Build(features Features, h *handler.Handler, oauthHandlers *handler.OAuthHandlers, mw Middleware) []Entry {
	corsMW, rateLimitMW := mw.CORS, mw.RateLimit
	csrfTokenMW, csrfMW := mw.CSRFToken, mw.CSRF
	authMW, adminMW := mw.Auth, mw.Admin
	pendingMW := mw.AuthPending
	if pendingMW == nil {
		pendingMW = authMW
	}
	operation := func(key string) func(http.Handler) http.Handler {
		if mw.AppOperation != nil {
			return mw.AppOperation(key)
		}
		return adminMW
	}
	orgMemberMW, orgAdminMW, orgOwnerMW := mw.OrgMember, mw.OrgAdmin, mw.OrgOwner
	orgOperation := func(key string, legacy func(http.Handler) http.Handler) func(http.Handler) http.Handler {
		if features.OrgPermissions && mw.OrgOperation != nil {
			return mw.OrgOperation(key)
		}
		return legacy
	}

	// CORS remains outermost so preflight exits before rate limiting or auth.
	wrappedAdminListAuditLogs := corsMW(rateLimitMW(authMW(operation("goauth.app.audit.read")(http.HandlerFunc(h.AdminListAuditLogs)))))
	wrappedAdminListUserAuditLogs := corsMW(rateLimitMW(authMW(operation("goauth.app.audit.read")(http.HandlerFunc(h.AdminListUserAuditLogs)))))
	wrappedAdminListSessions := corsMW(rateLimitMW(authMW(operation("goauth.app.sessions.read")(http.HandlerFunc(h.AdminListSessions)))))
	entries := []Entry{
		{routes.Login, corsMW(rateLimitMW(csrfTokenMW(csrfMW(http.HandlerFunc(h.Login)))))},
		{routes.AdminLogin, corsMW(rateLimitMW(csrfTokenMW(csrfMW(http.HandlerFunc(h.AdminLogin)))))},
		{routes.ForgotPassword, corsMW(rateLimitMW(csrfTokenMW(csrfMW(http.HandlerFunc(h.ForgotPassword)))))},
		{routes.ResetPassword, corsMW(rateLimitMW(csrfTokenMW(csrfMW(http.HandlerFunc(h.ResetPassword)))))},
		{routes.VerifyEmail, corsMW(rateLimitMW(csrfTokenMW(csrfMW(http.HandlerFunc(h.VerifyEmail)))))},
		{routes.RequestTwoFactorSettingsChallenge, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.RequestTwoFactorSettingsChallenge))))))},
		{routes.VerifyTwoFactor, corsMW(rateLimitMW(csrfTokenMW(csrfMW(http.HandlerFunc(h.VerifyTwoFactor)))))},
		{routes.ResendTwoFactor, corsMW(rateLimitMW(csrfTokenMW(csrfMW(http.HandlerFunc(h.ResendTwoFactor)))))},
		{routes.EnableTwoFactor, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.Enable2FA))))))},
		{routes.DisableTwoFactor, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.Disable2FA))))))},
		{routes.Logout, corsMW(rateLimitMW(csrfTokenMW(csrfMW(pendingMW(http.HandlerFunc(h.Logout))))))},
		{routes.Me, corsMW(rateLimitMW(pendingMW(http.HandlerFunc(h.GetMe))))},
		{routes.CSRFToken, corsMW(csrfTokenMW(http.HandlerFunc(h.GetCSRFToken)))},
		{routes.ChangeName, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.ChangeName))))))},
		{routes.ListSessions, corsMW(rateLimitMW(authMW(http.HandlerFunc(h.ListSessions))))},
		{routes.RevokeSession, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.RevokeSession))))))},
		{routes.RevokeManySessions, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.RevokeManySessions))))))},
		{routes.RevokeAllSessions, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.RevokeAllSessions))))))},
		{routes.ChangePassword, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.ChangePassword))))))},
		{routes.RequestSetPassword, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.SetPasswordRequest))))))},
		{routes.ConfirmSetPassword, corsMW(rateLimitMW(csrfTokenMW(csrfMW(http.HandlerFunc(h.SetPasswordConfirm)))))},
		{routes.DeleteAccount, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.DeleteAccount))))))},
		{routes.RequestDeleteAccount, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.RequestDeleteAccount))))))},
		{routes.ConfirmDeleteAccount, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.ConfirmDeleteAccount))))))},
		{routes.ResendEmailVerification, corsMW(rateLimitMW(csrfTokenMW(csrfMW(h.ResendVerification(pendingMW(http.HandlerFunc(h.ResendVerificationToAccount)))))))},
		{routes.RefreshSession, corsMW(rateLimitMW(csrfTokenMW(csrfMW(http.HandlerFunc(h.RefreshToken)))))},
		{routes.AdminListUsers, corsMW(rateLimitMW(authMW(operation("goauth.app.users.read")(http.HandlerFunc(h.ListUsers)))))},
		{routes.AdminCountUsers, corsMW(rateLimitMW(authMW(operation("goauth.app.users.read")(http.HandlerFunc(h.CountUsers)))))},
		{routes.AdminGetUser, corsMW(rateLimitMW(authMW(operation("goauth.app.users.read")(http.HandlerFunc(h.GetUserDetail)))))},
		{routes.AdminUpdateUserRole, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.roles.assign")(http.HandlerFunc(h.UpdateUserRole)))))))},
		{routes.AdminBanUser, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.users.ban")(http.HandlerFunc(h.BanUser)))))))},
		{routes.AdminUnbanUser, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.users.unban")(http.HandlerFunc(h.UnbanUser)))))))},
		{routes.AdminDeleteUser, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.users.delete")(http.HandlerFunc(h.DeleteUser)))))))},
		{routes.AdminCreateUser, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.users.create")(http.HandlerFunc(h.AdminCreateUser)))))))},
		{routes.AdminListUserSessions, corsMW(rateLimitMW(authMW(operation("goauth.app.sessions.read")(http.HandlerFunc(h.AdminListUserSessions)))))},
		{routes.AdminRevokeUserSession, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.sessions.revoke")(http.HandlerFunc(h.AdminRevokeUserSession)))))))},
		{routes.AdminRevokeAllUserSessions, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.sessions.revoke")(http.HandlerFunc(h.RevokeUserSessions)))))))},
		{routes.AdminListAuditLogs, wrappedAdminListAuditLogs},
		{routes.AdminCountAuditLogs, wrappedAdminListAuditLogs},
		{routes.AdminListUserAuditLogs, wrappedAdminListUserAuditLogs},
		{routes.AdminCountUserAuditLogs, wrappedAdminListUserAuditLogs},
		{routes.AdminGetStats, corsMW(rateLimitMW(authMW(operation("goauth.app.stats.read")(http.HandlerFunc(h.GetAdminStats)))))},
		{routes.AdminGetRegistrationTrend, corsMW(rateLimitMW(authMW(operation("goauth.app.stats.read")(http.HandlerFunc(h.GetRegistrationTrend)))))},
		{routes.AdminGetLoginActivity, corsMW(rateLimitMW(authMW(operation("goauth.app.stats.read")(http.HandlerFunc(h.GetLoginActivity)))))},
		{routes.AdminListSessions, wrappedAdminListSessions},
		{routes.AdminCountSessions, wrappedAdminListSessions},
		{routes.AdminBulkBanUsers, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.users.ban")(http.HandlerFunc(h.BulkBanUsers)))))))},
		{routes.AdminBulkUnbanUsers, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.users.unban")(http.HandlerFunc(h.BulkUnbanUsers)))))))},
		{routes.AdminBulkDeleteUsers, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.users.delete")(http.HandlerFunc(h.BulkDeleteUsers)))))))},
		{routes.AdminBulkRevokeUserSessions, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.sessions.revoke")(http.HandlerFunc(h.BulkRevokeUserSessions)))))))},
	}

	if features.EmailChange {
		write := func(fn http.HandlerFunc) http.Handler { return corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(fn))))) }
		entries = append(entries, Entry{routes.RequestEmailChange, write(h.RequestEmailChange)}, Entry{routes.ConfirmEmailChange, write(h.ConfirmEmailChange)}, Entry{routes.ResendEmailChange, write(h.ResendEmailChange)}, Entry{routes.CancelEmailChange, write(h.CancelEmailChange)})
	}
	if features.AppPermissions {
		entries = append(entries, Entry{routes.GetAppAccess, corsMW(rateLimitMW(authMW(http.HandlerFunc(h.AppAccess))))})
	}
	if features.AppPermissionManagement {
		read := func(fn http.HandlerFunc, key string) http.Handler {
			return corsMW(rateLimitMW(authMW(operation(key)(fn))))
		}
		write := func(fn http.HandlerFunc, key string) http.Handler {
			return corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation(key)(fn))))))
		}
		entries = append(entries,
			Entry{routes.AdminListAppLibraryPermissions, corsMW(rateLimitMW(authMW(adminMW(http.HandlerFunc(h.AppLibraryPermissions)))))},
			Entry{routes.AdminListAppPermissions, read(h.ListAppPermissions, "goauth.app.permissions.read")},
			Entry{routes.AdminListAppRoles, read(h.ListAppRoles, "goauth.app.roles.read")},
			Entry{routes.AdminCreateAppRole, write(h.CreateAppRole, "goauth.app.roles.create")},
			Entry{routes.AdminUpdateAppRole, write(h.UpdateAppRole, "goauth.app.roles.update")},
			Entry{routes.AdminSetAppRolePermissions, write(h.SetAppRolePermissions, "goauth.app.roles.update")},
			Entry{routes.AdminDeleteAppRole, write(h.DeleteAppRole, "goauth.app.roles.delete")},
			Entry{routes.AdminGetAppUserRole, read(h.GetAppUserRole, "goauth.app.roles.read")},
			Entry{routes.AdminGetAppUserAccess, read(h.GetAppUserAccess, "goauth.app.roles.read")},
			Entry{routes.AdminSetAppUserRole, write(h.SetAppUserRole, "goauth.app.roles.assign")},
		)
	}
	if features.OrgPermissions {
		entries = append(entries, Entry{routes.GetOrgAccess, corsMW(rateLimitMW(authMW(http.HandlerFunc(h.OrgAccess))))})
	}
	if features.OrgPermissionManagement {
		entries = append(entries, Entry{routes.InitializeOrgPermissions, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(orgMemberMW(http.HandlerFunc(h.InitializeOrgPermissions)))))))})

		read := func(fn http.HandlerFunc, key string) http.Handler {
			return corsMW(rateLimitMW(authMW(orgMemberMW(orgOperation(key, orgMemberMW)(fn)))))
		}
		write := func(fn http.HandlerFunc, key string) http.Handler {
			return corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(orgMemberMW(orgOperation(key, orgMemberMW)(fn)))))))
		}
		entries = append(entries,
			Entry{routes.ListOrgLibraryPermissions, corsMW(rateLimitMW(authMW(orgMemberMW(http.HandlerFunc(h.OrgLibraryPermissions)))))},
			Entry{routes.ListOrgPermissions, read(h.ListOrgPermissions, "goauth.org.permissions.read")},
			Entry{routes.ListOrgRoles, read(h.ListOrgRoles, "goauth.org.roles.read")},
			Entry{routes.CreateOrgRole, write(h.CreateOrgRole, "goauth.org.roles.create")},
			Entry{routes.UpdateOrgRole, write(h.UpdateOrgRole, "goauth.org.roles.update")},
			Entry{routes.SetOrgRolePermissions, write(h.SetOrgRolePermissions, "goauth.org.roles.update")},
			Entry{routes.DeleteOrgRole, write(h.DeleteOrgRole, "goauth.org.roles.delete")},
			Entry{routes.GetOrgMemberRole, read(h.GetOrgMemberRole, "goauth.org.roles.read")},
			Entry{routes.GetOrgMemberAccess, read(h.GetOrgMemberAccess, "goauth.org.roles.read")},
			Entry{routes.SetOrgMemberRole, write(h.SetOrgMemberRole, "goauth.org.roles.assign")},
		)
	}
	if features.EmailRegistration {
		entries = append(entries,
			Entry{routes.Register, corsMW(rateLimitMW(csrfTokenMW(csrfMW(http.HandlerFunc(h.Register)))))},
		)
	}

	if features.Invite {
		entries = append(entries,
			Entry{routes.LookupInvite, corsMW(rateLimitMW(csrfTokenMW(csrfMW(http.HandlerFunc(h.LookupInvite)))))},
			Entry{routes.RegisterWithInvite, corsMW(rateLimitMW(csrfTokenMW(csrfMW(http.HandlerFunc(h.InviteRegister)))))},
			Entry{routes.AdminCreateInvite, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.invites.create")(http.HandlerFunc(h.CreateInvite)))))))},
			Entry{routes.AdminListInvites, corsMW(rateLimitMW(authMW(operation("goauth.app.invites.read")(http.HandlerFunc(h.ListInvites)))))},
			Entry{routes.AdminCountInvites, corsMW(rateLimitMW(authMW(operation("goauth.app.invites.read")(http.HandlerFunc(h.CountInvites)))))},
			Entry{routes.AdminRevokeInvite, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.invites.revoke")(http.HandlerFunc(h.RevokeInvite)))))))},
			Entry{routes.AdminResendInvite, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.invites.resend")(http.HandlerFunc(h.ResendInvite)))))))},
			Entry{routes.AdminDeleteInvite, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.invites.delete")(http.HandlerFunc(h.HardDeleteInvite)))))))},
			Entry{routes.AdminBulkSendInvites, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.invites.create")(http.HandlerFunc(h.BulkSendInvites)))))))},
			Entry{routes.AdminBulkResendInvites, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.invites.resend")(http.HandlerFunc(h.BulkResendInvites)))))))},
			Entry{routes.AdminBulkRevokeInvites, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.invites.revoke")(http.HandlerFunc(h.BulkRevokeInvites)))))))},
			Entry{routes.AdminBulkDeleteInvites, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(operation("goauth.app.invites.delete")(http.HandlerFunc(h.BulkDeleteInvites)))))))},
		)
	}

	if features.OAuth {
		entries = append(entries, Entry{routes.StartOAuthInvite, corsMW(rateLimitMW(csrfTokenMW(csrfMW(http.HandlerFunc(oauthHandlers.InitiateInvite)))))}, Entry{routes.VerifyOAuthInvite, corsMW(rateLimitMW(csrfTokenMW(csrfMW(http.HandlerFunc(oauthHandlers.VerifyInviteEmail)))))})
		wrappedOAuthCallback := corsMW(rateLimitMW(http.HandlerFunc(oauthHandlers.Callback)))
		entries = append(entries,
			Entry{routes.StartOAuth, corsMW(rateLimitMW(http.HandlerFunc(oauthHandlers.Initiate)))},
			Entry{routes.OAuthCallback, wrappedOAuthCallback},
			Entry{routes.OAuthCallbackPost, wrappedOAuthCallback},
			Entry{routes.LinkOAuth, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(oauthHandlers.InitiateLink))))))},
			Entry{routes.UnlinkOAuth, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(oauthHandlers.Unlink))))))},
			Entry{routes.ListOAuthProviders, corsMW(rateLimitMW(authMW(http.HandlerFunc(oauthHandlers.ListConnected))))},
		)
	}

	if features.Organizations {
		wrappedAdminListOrgs := corsMW(rateLimitMW(authMW(adminMW(http.HandlerFunc(h.AdminListOrgs)))))
		wrappedAdminListOrgMembers := corsMW(rateLimitMW(authMW(adminMW(http.HandlerFunc(h.AdminListOrgMembers)))))
		wrappedAdminListUserOrgs := corsMW(rateLimitMW(authMW(adminMW(http.HandlerFunc(h.AdminListUserOrgs)))))
		entries = append(entries,
			Entry{routes.CreateOrg, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.CreateOrg))))))},
			Entry{routes.ListOrgs, corsMW(rateLimitMW(authMW(http.HandlerFunc(h.ListUserOrgs))))},
			Entry{routes.CountOrgs, corsMW(rateLimitMW(authMW(http.HandlerFunc(h.CountUserOrgs))))},
			Entry{routes.GetOrg, corsMW(rateLimitMW(authMW(orgMemberMW(http.HandlerFunc(h.GetOrg)))))},
			Entry{routes.UpdateOrg, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(orgMemberMW(orgOperation("goauth.org.organization.update", orgAdminMW)(http.HandlerFunc(h.UpdateOrg))))))))},
			Entry{routes.DeleteOrg, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(orgMemberMW(orgOperation("goauth.org.organization.delete", orgOwnerMW)(http.HandlerFunc(h.DeleteOrg))))))))},
			Entry{routes.ListOrgMembers, corsMW(rateLimitMW(authMW(orgMemberMW(http.HandlerFunc(h.ListOrgMembers)))))},
			Entry{routes.CountOrgMembers, corsMW(rateLimitMW(authMW(orgMemberMW(http.HandlerFunc(h.CountOrgMembers)))))},
			Entry{routes.RemoveOrgMember, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(orgMemberMW(orgOperation("goauth.org.members.remove", orgAdminMW)(http.HandlerFunc(h.RemoveMember))))))))},
			Entry{routes.UpdateOrgMemberRole, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(orgMemberMW(orgOperation("goauth.org.roles.assign", orgAdminMW)(http.HandlerFunc(h.UpdateMemberRole))))))))},
			Entry{routes.AdminListOrgs, wrappedAdminListOrgs},
			Entry{routes.AdminCountOrgs, wrappedAdminListOrgs},
			Entry{routes.AdminGetOrg, corsMW(rateLimitMW(authMW(adminMW(http.HandlerFunc(h.AdminGetOrg)))))},
			Entry{routes.AdminListOrgMembers, wrappedAdminListOrgMembers},
			Entry{routes.AdminCountOrgMembers, wrappedAdminListOrgMembers},
			Entry{routes.AdminAddOrgMember, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(adminMW(http.HandlerFunc(h.AdminAddOrgMember)))))))},
			Entry{routes.AdminDeleteOrg, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(adminMW(http.HandlerFunc(h.AdminDeleteOrg)))))))},
			Entry{routes.AdminRemoveOrgMember, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(adminMW(http.HandlerFunc(h.AdminRemoveOrgMember)))))))},
			Entry{routes.AdminUpdateOrgMemberRole, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(adminMW(http.HandlerFunc(h.AdminUpdateOrgMemberRole)))))))},
			Entry{routes.AdminListUserOrgs, wrappedAdminListUserOrgs},
			Entry{routes.AdminCountUserOrgs, wrappedAdminListUserOrgs},
			Entry{routes.LeaveOrg, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(orgMemberMW(http.HandlerFunc(h.LeaveOrg)))))))},
			Entry{routes.SetActiveOrg, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.SetActiveOrg))))))},
			Entry{routes.ClearActiveOrg, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.ClearActiveOrg))))))},
			Entry{routes.CreateOrgInvite, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(orgMemberMW(orgOperation("goauth.org.invites.create", orgAdminMW)(http.HandlerFunc(h.CreateOrgInvite))))))))},
			Entry{routes.AcceptOrgInvite, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(http.HandlerFunc(h.AcceptOrgInvite))))))},
			Entry{routes.ListOrgInvites, corsMW(rateLimitMW(authMW(orgMemberMW(orgOperation("goauth.org.invites.read", orgAdminMW)(http.HandlerFunc(h.ListOrgInvites))))))},
			Entry{routes.CountOrgInvites, corsMW(rateLimitMW(authMW(orgMemberMW(orgOperation("goauth.org.invites.read", orgAdminMW)(http.HandlerFunc(h.CountOrgInvites))))))},
			Entry{routes.ResendOrgInvite, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(orgMemberMW(orgOperation("goauth.org.invites.resend", orgAdminMW)(http.HandlerFunc(h.ResendOrgInvite))))))))},
			Entry{routes.DeleteOrgInvite, corsMW(rateLimitMW(csrfTokenMW(csrfMW(authMW(orgMemberMW(orgOperation("goauth.org.invites.delete", orgAdminMW)(http.HandlerFunc(h.DeleteOrgInvite))))))))},
		)
	}

	return entries
}
