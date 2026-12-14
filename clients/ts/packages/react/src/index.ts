/**
 * `@go-auth/react`: React bindings for `@go-auth/client`.
 *
 * - `createGoAuthClient` / `createGoAuthAdminClient`: the client with typed
 *   hooks attached (`goAuth.useAuth()`, `goAuth.useCan(...)`, ...).
 * - `<GoAuthProvider>`, `<AuthGate>`, `<Can>`: components.
 * - `<GoAuthData>`: data a server loaded (`prefetch`), for the data hooks.
 * - `useAction`: a write with its pending state and error.
 * - Data hooks for organizations, sessions and administration.
 */
// Everything from @go-auth/client (errors, helpers, types), so an app imports
// from this one package. `createGoAuthClient` below replaces the client's own.
export * from "@go-auth/client";
export { createGoAuthAdminClient, createGoAuthClient } from "./client.js";
export type { AccessHooks, AuthStateOf, GoAuthReactAdminClient, GoAuthReactClient, SessionHooks } from "./client.js";
export { GoAuthProvider, type AnyClient, type GoAuthProviderProps } from "./context.js";
export { GoAuthData, type GoAuthDataProps } from "./data.js";
export { AuthGate, type AuthGateProps } from "./gate.js";
export { Can } from "./can.js";
export type { AppKeyOf, CanProps, CheckOptions, ClientMethod, OrgKeyOf, PermissionCheck } from "./access.js";
export { useAction, type Action, type ActionOptions, type ActionResult } from "./action.js";
export type { PagedResource, Resource } from "./resource.js";
export type { PrefetchedData, ResourceState } from "@go-auth/client/resources";
export {
  useOrgInvites,
  useOrgMembers,
  useOrgPermissions,
  useOrgRoles,
  useOrganization,
  useOrganizations,
  useSessions,
  type OrgInvitesParams,
  type OrgMembersParams,
  type OrganizationsParams,
} from "./hooks.js";
export {
  useAdminAuditLogs,
  useAdminInvites,
  useAdminLogins,
  useAdminOrg,
  useAdminOrgMembers,
  useAdminOrgs,
  useAdminRegistrations,
  useAdminSessions,
  useAdminStats,
  useAdminUser,
  useAdminUserAuditLogs,
  useAdminUserOrgs,
  useAdminUserSessions,
  useAdminUsers,
  useAppPermissions,
  useAppRoles,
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
} from "./admin.js";
