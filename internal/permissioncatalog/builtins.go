package permissioncatalog

import "github.com/nazimdjebloun/go-auth/permission"

// Builtins uses the same declarations as application code.
func Builtins() []Definition {
	return []Definition{
		app("goauth.app.audit.read", "Read audit records", "Inspect application audit records"),
		app("goauth.app.invites.create", "Create signup invitations", "Invite accounts to the application"),
		app("goauth.app.invites.delete", "Delete signup invitations", "Delete signup invitations"),
		app("goauth.app.invites.read", "Read signup invitations", "Inspect signup invitations"),
		app("goauth.app.invites.resend", "Resend signup invitations", "Resend invitation email"),
		app("goauth.app.invites.revoke", "Revoke signup invitations", "Revoke pending signup invitations"),
		app("goauth.app.permissions.read", "Read permissions", "read custom application permissions"),
		app("goauth.app.roles.assign", "Assign roles", "Replace account application roles"),
		app("goauth.app.roles.create", "Create roles", "create custom application roles"),
		app("goauth.app.roles.delete", "Delete roles", "delete custom application roles"),
		app("goauth.app.roles.read", "Read roles", "read custom application roles"),
		app("goauth.app.roles.update", "Update roles", "update custom application roles"),
		app("goauth.app.sessions.read", "Read sessions", "Inspect and list application sessions"),
		app("goauth.app.sessions.revoke", "Revoke sessions", "Revoke sessions through application administration"),
		app("goauth.app.stats.read", "Read statistics", "Inspect account and session statistics"),
		app("goauth.app.users.ban", "Ban accounts", "Ban application accounts"),
		app("goauth.app.users.create", "Create accounts", "Create application accounts"),
		app("goauth.app.users.delete", "Delete accounts", "Delete application accounts"),
		app("goauth.app.users.read", "Read accounts", "Inspect and list application accounts"),
		app("goauth.app.users.unban", "Unban accounts", "Unban application accounts"),
		org("goauth.org.organization.delete", "Delete organization", "Delete organization within this organization"),
		org("goauth.org.invites.create", "Create invitations", "Create invitations within this organization").DefaultFor(permission.OrgAdmin),
		org("goauth.org.invites.delete", "Delete invitations", "Delete invitations within this organization").DefaultFor(permission.OrgAdmin),
		org("goauth.org.invites.read", "Read invitations", "Read invitations within this organization").DefaultFor(permission.OrgAdmin),
		org("goauth.org.invites.resend", "Resend invitations", "Resend invitations within this organization").DefaultFor(permission.OrgAdmin),
		org("goauth.org.members.create", "Add members", "Add members within this organization").DefaultFor(permission.OrgAdmin),
		org("goauth.org.members.read", "Read members", "Read members within this organization").DefaultFor(permission.OrgAdmin, permission.OrgMember),
		org("goauth.org.members.remove", "Remove members", "Remove members within this organization").DefaultFor(permission.OrgAdmin),
		org("goauth.org.permissions.read", "Read permissions", "Read permissions within this organization").DefaultFor(permission.OrgAdmin),
		org("goauth.org.organization.read", "Read organization", "Read organization within this organization").DefaultFor(permission.OrgAdmin, permission.OrgMember),
		org("goauth.org.roles.assign", "Assign roles", "Assign roles within this organization").DefaultFor(permission.OrgAdmin),
		org("goauth.org.roles.create", "Create roles", "Create roles within this organization"),
		org("goauth.org.roles.delete", "Delete roles", "Delete roles within this organization"),
		org("goauth.org.roles.read", "Read roles", "Read roles within this organization").DefaultFor(permission.OrgAdmin),
		org("goauth.org.roles.update", "Update roles", "Update roles within this organization"),
		org("goauth.org.organization.update", "Update organization", "Update organization within this organization").DefaultFor(permission.OrgAdmin),
	}
}
