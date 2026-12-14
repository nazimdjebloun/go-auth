import type {
  AdminAuditLogEntry,
  AdminStats,
  AdminUserDetail,
  AppPermission,
  AppRole,
  DailyCount,
  Invite,
  OrgMemberDetail,
  Organization,
  Session,
  User,
} from "@go-auth/client";
import {
  goAuthQueries,
  type AdminAuditLogFilterParams,
  type AdminAuditLogsParams,
  type AdminInviteFilterParams,
  type AdminInvitesParams,
  type AdminOrgFilterParams,
  type AdminOrgMembersParams,
  type AdminOrgsParams,
  type AdminSessionFilterParams,
  type AdminSessionsParams,
  type AdminUserAuditLogsParams,
  type AdminUserFilterParams,
  type AdminUserOrgsParams,
  type AdminUsersParams,
  type LoginStatsParams,
  type StatsRangeParams,
} from "@go-auth/client/resources";
import { usePaged, useResource, type PagedResource, type Resource } from "./resource.js";

export type {
  AdminAuditLogFilterParams,
  AdminAuditLogsParams,
  AdminInviteFilterParams,
  AdminInvitesParams,
  AdminOrgFilterParams,
  AdminOrgMembersParams,
  AdminOrgsParams,
  AdminSessionFilterParams,
  AdminSessionsParams,
  AdminUserAuditLogsParams,
  AdminUserFilterParams,
  AdminUserOrgsParams,
  AdminUsersParams,
  LoginStatsParams,
  StatsRangeParams,
};

const admin = goAuthQueries.admin;

// Every hook below calls `/admin/*` with the signed-in user's session. go-auth
// allows each call by the user's app role (see `goAuth.admin`); a refused call
// lands in `error` as a `GoAuthError` with code `forbidden`. List hooks load one
// page (`offset`/`limit`; go-auth's default page is 20, its largest 100) and its
// `total` from the list's count route. Every hook reloads after any
// `goAuth.admin` write. Pass `null` for an id to skip loading.

// --- Users ------------------------------------------------------------------

/** One page of accounts and how many match (`goauth.app.users.read`). */
export function useAdminUsers(params?: AdminUsersParams): PagedResource<User> {
  return usePaged(admin.users(params));
}

/** One account with its session count, password flag and OAuth providers (`goauth.app.users.read`). */
export function useAdminUser(userId: string | null | undefined): Resource<AdminUserDetail> {
  return useResource(admin.user(userId));
}

/** An account's active sessions, up to 100 (`goauth.app.sessions.read`). */
export function useAdminUserSessions(userId: string | null | undefined): Resource<Session[]> {
  return useResource(admin.userSessions(userId));
}

/** One page of the audit events that target an account, and how many match (`goauth.app.audit.read`). */
export function useAdminUserAuditLogs(
  userId: string | null | undefined,
  params?: AdminUserAuditLogsParams,
): PagedResource<AdminAuditLogEntry> {
  return usePaged(admin.userAuditLogs(userId, params));
}

/** One page of the organizations an account belongs to, and how many. Protected admin only; needs the `organizations` feature. */
export function useAdminUserOrgs(userId: string | null | undefined, params?: AdminUserOrgsParams): PagedResource<Organization> {
  return usePaged(admin.userOrgs(userId, params));
}

// --- Sessions, audit log, stats -----------------------------------------------

/** One page of active sessions across every account, and how many match (`goauth.app.sessions.read`). */
export function useAdminSessions(params?: AdminSessionsParams): PagedResource<Session> {
  return usePaged(admin.sessions(params));
}

/** One page of the audit log and how many events match (`goauth.app.audit.read`). */
export function useAdminAuditLogs(params?: AdminAuditLogsParams): PagedResource<AdminAuditLogEntry> {
  return usePaged(admin.auditLogs(params));
}

/** Account and session totals (`goauth.app.stats.read`). */
export function useAdminStats(): Resource<AdminStats> {
  return useResource(admin.stats());
}

/** Sign-ups per day between `from` and `to` (RFC 3339; `goauth.app.stats.read`), one entry per UTC day. */
export function useAdminRegistrations(range: StatsRangeParams | null | undefined): Resource<DailyCount[]> {
  return useResource(admin.registrations(range));
}

/** Password sign-ins per day, for everyone or one `userId` (`goauth.app.stats.read`; needs the audit log). */
export function useAdminLogins(range: LoginStatsParams | null | undefined): Resource<DailyCount[]> {
  return useResource(admin.logins(range));
}

// --- Signup invitations -----------------------------------------------------------

/** One page of signup invitations and how many match (`goauth.app.invites.read`; needs the `invites` feature). */
export function useAdminInvites(params?: AdminInvitesParams): PagedResource<Invite> {
  return usePaged(admin.invites(params));
}

// --- Organizations (protected admin only) -------------------------------------------

/** One page of every organization and how many match. Protected admin only; needs the `organizations` feature. */
export function useAdminOrgs(params?: AdminOrgsParams): PagedResource<Organization> {
  return usePaged(admin.orgs(params));
}

/** Any organization, member or not. Protected admin only. */
export function useAdminOrg(orgId: string | null | undefined): Resource<Organization> {
  return useResource(admin.org(orgId));
}

/** One page of an organization's members with their full accounts, and how many match. Protected admin only. */
export function useAdminOrgMembers(
  orgId: string | null | undefined,
  params?: AdminOrgMembersParams,
): PagedResource<OrgMemberDetail> {
  return usePaged(admin.orgMembers(orgId, params));
}

// --- App roles and permissions ------------------------------------------------

/** Every app role with its permission keys, up to 100 (`goauth.app.roles.read`; needs `appPermissionManagement`). */
export function useAppRoles(): Resource<AppRole[]> {
  return useResource(goAuthQueries.appRoles());
}

/**
 * Every app permission definition, go-auth's built-in `goauth.app.*` keys and
 * the backend's own, up to 100 (`goauth.app.permissions.read`). This is the
 * list a role editor offers.
 */
export function useAppPermissions(): Resource<AppPermission[]> {
  return useResource(goAuthQueries.appPermissions());
}
