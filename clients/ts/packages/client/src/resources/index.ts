/**
 * `@go-auth/client/resources`: the data layer framework packages share.
 *
 * - `goAuthQueries`: every piece of go-auth data a UI shows, as a key and a
 *   loader, with defaults (page sizes) included.
 * - `changesOf`: which keys a write changed, from the client's `changed` event.
 * - `ResourceCache` / `resourceCacheOf`: a cache that applies both, for
 *   framework packages.
 * - `checkPermission`, `accessTargetOf`: `can` checks over loaded access.
 * - `prefetch`: queries loaded on a server, as plain data a framework
 *   package hands to its hooks (`ResourceCache.seed` in the browser).
 *
 * A framework package only connects these to its reactivity; the keys, the
 * loaders and the reload rules stay here, the same for every framework.
 */
export { keyHash, keyStartsWith, paramsPart, type KeyPart, type ResourceKey } from "./keys.js";
export {
  filtersOf,
  goAuthQueries,
  PAGE,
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
  type Optional,
  type OrgInvitesParams,
  type OrgMembersParams,
  type OrganizationsParams,
  type PagedQuery,
  type Query,
  type ResourceClient,
  type StatsRangeParams,
} from "./queries.js";
export { changesOf, ownChangesOf, type ResourceChanges } from "./invalidation.js";
export { prefetch, prefetchedValue, type PrefetchedData, type PrefetchedEntry } from "./prefetch.js";
export {
  FORGET_AFTER_MS,
  IDLE,
  LOADING,
  pagedState,
  REVALIDATE_AFTER_MS,
  ResourceCache,
  resourceActive,
  resourceCacheOf,
  type ResourceState,
} from "./cache.js";
export {
  accessScopeOf,
  accessTargetOf,
  checkPermission,
  type AppKeyOf,
  type CheckOptions,
  type ClientMethod,
  type OrgKeyOf,
  type PermissionCheck,
} from "./access.js";
