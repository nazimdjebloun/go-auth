import type { AnyGoAuthAdminClient } from "../admin.js";
import type { AdminNamespace, AnyGoAuthClient, EndpointMethods } from "../client.js";
import type {
  AdminAuditLogEntry,
  AdminStats,
  AdminUserDetail,
  DailyCount,
  Invite,
  OrgInvite,
  OrgMemberDetail,
  OrgMemberView,
  Organization,
  Session,
  SessionListResponse,
  User,
} from "../generated/types.js";
import type { AppPermission, AppRole, OrgPermission, OrgPermissionRole } from "../roles.js";
import type { RequestOptions } from "../transport/types.js";
import type { AppAccessSnapshot, OrgAccessSnapshot } from "../types.js";
import { paramsPart, type ResourceKey } from "./keys.js";

/** The clients the queries load with: the app client or the admin-panel client. */
export type ResourceClient = AnyGoAuthClient | AnyGoAuthAdminClient;

/**
 * One piece of go-auth data: where it lives in a cache (`key`) and how to
 * load it (`load`). Framework packages turn a query into their own reactive
 * value.
 */
export interface Query<T> {
  readonly key: ResourceKey;
  /**
   * Loads the value. `signal` aborts the request: a cache passes one so a
   * load that started before a sign-in or sign-out is cancelled.
   */
  load(client: ResourceClient, signal?: AbortSignal): Promise<T>;
  /**
   * The value carries methods (`can`, `canAll`, `canCall`, ...) as
   * non-enumerable properties. A cache that copies plain data (JSON
   * serialization, for example) drops them: keep the object as it is, or
   * rebuild the checks with `hasPermission`.
   */
  readonly hasMethods?: true | undefined;
}

/**
 * One page of a go-auth list (`list`) and how many rows match its filters
 * (`count`, from the list's `/count` route). The count's key holds the
 * filters only, so turning pages or re-sorting reuses it.
 */
export interface PagedQuery<T> {
  readonly list: Query<T[]>;
  readonly count: Query<number>;
}

/** The most items a query loads when the caller gives no `limit`: go-auth's largest page. */
export const PAGE = 100;

/** The parameters that pick a page or its order, not which rows match. */
const PAGING = new Set(["offset", "limit", "orderBy", "orderDirection"]);

/** `params` without paging and sorting: what the matching `/count` route takes. */
export function filtersOf(params: object | null | undefined): Record<string, unknown> {
  return Object.fromEntries(Object.entries(params ?? {}).filter(([name, value]) => !PAGING.has(name) && value !== undefined));
}

/** A loader: the client, and the request options that carry the abort signal. */
type Loader<T> = (client: ResourceClient, options: RequestOptions) => Promise<T>;

function query<T>(key: ResourceKey, loader: Loader<T>, hasMethods?: true): Query<T> {
  const load = (client: ResourceClient, signal?: AbortSignal) => loader(client, signal ? { signal } : {});
  return hasMethods ? { key, load, hasMethods } : { key, load };
}

function paged<T, P extends object>(
  base: ResourceKey,
  params: P | undefined,
  list: (client: ResourceClient, params: P | undefined, options: RequestOptions) => Promise<T[]>,
  count: (client: ResourceClient, filters: Record<string, unknown>, options: RequestOptions) => Promise<number>,
): PagedQuery<T> {
  const filters = filtersOf(params);
  return {
    list: query([...base, "list", paramsPart(params)], (client, options) => list(client, params, options)),
    count: query([...base, "count", filters], (client, options) => count(client, filters, options)),
  };
}

/**
 * A query that needs an id (or range): given one, the query; given `null`,
 * `undefined` or `""`, `null`, so a framework hook can skip loading until
 * a route parameter is known.
 */
export interface Optional<A, R, Rest extends unknown[] = []> {
  (arg: A, ...rest: Rest): R;
  (arg: A | null | undefined, ...rest: Rest): R | null;
}

function optional<A, R, Rest extends unknown[] = []>(make: (arg: A, ...rest: Rest) => R): Optional<A, R, Rest> {
  return ((arg: A | null | undefined, ...rest: Rest) => (arg ? make(arg, ...rest) : null)) as Optional<A, R, Rest>;
}

// The clients' namespaces: the queries only run where the feature is on, and
// a turned-off feature rejects with GoAuthFeatureDisabledError at call time.
/** The methods of a client with every feature on. */
type Methods = EndpointMethods;
type OrgsApi = Methods["orgs"];

const orgsOf = (client: ResourceClient) => (client as unknown as Methods).orgs;
const adminOf = (client: ResourceClient) => (client as unknown as { admin: AdminNamespace }).admin;
const sessionsOf = (client: ResourceClient) => (client as unknown as Methods).sessions;

type ParamsOf<F extends (params: never, ...rest: never[]) => unknown> = NonNullable<Parameters<F>[0]>;

/** `orgs.list` parameters: filters, `offset`/`limit` (default 100) and sorting. */
export type OrganizationsParams = NonNullable<Parameters<OrgsApi["list"]>[0]>;
/** `orgs.members.list` parameters without the `orgId`. */
export type OrgMembersParams = Omit<Parameters<OrgsApi["members"]["list"]>[0], "orgId">;
/** `orgs.invites.list` parameters without the `orgId`. */
export type OrgInvitesParams = Omit<Parameters<OrgsApi["invites"]["list"]>[0], "orgId">;
/** `admin.users.list` parameters: filters, `offset`/`limit` (default 20) and sorting. */
export type AdminUsersParams = ParamsOf<AdminNamespace["users"]["list"]>;
export type AdminUserFilterParams = ParamsOf<AdminNamespace["users"]["count"]>;
export type AdminSessionsParams = ParamsOf<AdminNamespace["sessions"]["list"]>;
export type AdminSessionFilterParams = ParamsOf<AdminNamespace["sessions"]["count"]>;
export type AdminAuditLogsParams = ParamsOf<AdminNamespace["auditLogs"]["list"]>;
export type AdminAuditLogFilterParams = ParamsOf<AdminNamespace["auditLogs"]["count"]>;
export type AdminUserAuditLogsParams = Omit<ParamsOf<AdminNamespace["users"]["auditLogs"]["list"]>, "userId">;
export type AdminUserOrgsParams = Omit<ParamsOf<AdminNamespace["users"]["orgs"]["list"]>, "userId">;
export type AdminInvitesParams = ParamsOf<AdminNamespace["invites"]["list"]>;
export type AdminInviteFilterParams = ParamsOf<AdminNamespace["invites"]["count"]>;
export type AdminOrgsParams = ParamsOf<AdminNamespace["orgs"]["list"]>;
export type AdminOrgFilterParams = ParamsOf<AdminNamespace["orgs"]["count"]>;
export type AdminOrgMembersParams = Omit<ParamsOf<AdminNamespace["orgs"]["members"]["list"]>, "orgId">;
export type StatsRangeParams = ParamsOf<AdminNamespace["stats"]["registrations"]>;
export type LoginStatsParams = ParamsOf<AdminNamespace["stats"]["logins"]>;

// Org lists load 100 rows unless told otherwise: enough for a sidebar or a
// members table in most apps.
const page = <P extends { limit?: number | undefined }>(params: P | undefined): P => ({ limit: PAGE, ...params }) as P;

function orgMemberAccess(orgId: string, userId: string): Query<OrgAccessSnapshot<string>>;
function orgMemberAccess(orgId: string | null | undefined, userId: string | null | undefined): Query<OrgAccessSnapshot<string>> | null;
function orgMemberAccess(orgId: string | null | undefined, userId: string | null | undefined): Query<OrgAccessSnapshot<string>> | null {
  if (!orgId || !userId) return null;
  return query(["org", orgId, "member", userId, "access"], (c, o) => orgsOf(c).members.getAccess({ orgId, userId }, o), true);
}

/**
 * The go-auth data framework packages load and cache, as {@link Query}s. Each
 * key's place in the tree decides which writes reload it (see
 * `changesOf`), so every framework package uses these instead of its own keys.
 *
 * | key | data |
 * | --- | --- |
 * | `["sessions"]` | your sessions |
 * | `["access"]` | your app access |
 * | `["orgs", ...]` | your organizations |
 * | `["org", orgId, ...]` | one organization and its members, invites, roles, permissions, access |
 * | `["app", ...]` | app roles, app permissions, another user's app access |
 * | `["admin", ...]` | everything `admin.*` lists |
 */
export const goAuthQueries = {
  /** Your sessions and `currentSessionId` (up to 100). */
  sessions: (): Query<SessionListResponse> => query(["sessions"], (c, o) => sessionsOf(c).list({ limit: PAGE }, o)),
  /** Your app role and what it allows, with `can()`. Needs `appPermissions`. */
  appAccess: (): Query<AppAccessSnapshot<string>> =>
    query(["access"], (c, o) => (c as unknown as { access: { get(options?: RequestOptions): Promise<AppAccessSnapshot<string>> } }).access.get(o), true),
  /** One page of your organizations (default 100 rows) and how many there are. */
  orgs: (params?: OrganizationsParams): PagedQuery<Organization> =>
    paged(
      ["orgs"],
      page(params),
      (c, p, o) => orgsOf(c).list(p, o).then((res) => res.orgs),
      (c, filters, o) => orgsOf(c).count(filters, o).then((res) => res.count),
    ),
  /** One organization. */
  org: optional((orgId: string): Query<Organization> => query(["org", orgId], (c, o) => orgsOf(c).get({ orgId }, o))),
  /** One page of an organization's members (default 100) and how many match. */
  orgMembers: optional(
    (orgId: string, params?: OrgMembersParams): PagedQuery<OrgMemberView> =>
      paged(
        ["org", orgId, "members"],
        page(params),
        (c, p, o) => orgsOf(c).members.list({ ...p, orgId }, o).then((res) => res.members),
        (c, filters, o) => orgsOf(c).members.count({ ...filters, orgId }, o).then((res) => res.count),
      ),
  ),
  /** One page of an organization's invites (default 100) and how many match. */
  orgInvites: optional(
    (orgId: string, params?: OrgInvitesParams): PagedQuery<OrgInvite> =>
      paged(
        ["org", orgId, "invites"],
        page(params),
        (c, p, o) => orgsOf(c).invites.list({ ...p, orgId }, o).then((res) => res.invites),
        (c, filters, o) => orgsOf(c).invites.count({ ...filters, orgId }, o).then((res) => res.count),
      ),
  ),
  /** An organization's roles (up to 100). Needs `orgPermissionManagement`. */
  orgRoles: optional(
    (orgId: string): Query<OrgPermissionRole[]> =>
      query(["org", orgId, "roles"], (c, o) => orgsOf(c).roles.list({ orgId, limit: PAGE }, o).then((res) => res.roles)),
  ),
  /** An organization's permission definitions (up to 100), for a role editor. */
  orgPermissions: optional(
    (orgId: string): Query<OrgPermission[]> =>
      query(["org", orgId, "permissions"], (c, o) =>
        orgsOf(c).permissions.list({ orgId, limit: PAGE }, o).then((res) => res.permissions),
      ),
  ),
  /** Your role in an organization and what it allows, with `can()`. */
  orgAccess: optional(
    (orgId: string): Query<OrgAccessSnapshot<string>> => query(["org", orgId, "access"], (c, o) => orgsOf(c).getAccess({ orgId }, o), true),
  ),
  /** A member's org role and permissions, with `can()`. Needs `orgPermissionManagement`. */
  orgMemberAccess,
  /** Another account's app role and permissions, with `can()` (`goauth.app.roles.read`). */
  userAppAccess: optional(
    (userId: string): Query<AppAccessSnapshot<string>> =>
      query(["app", "user", userId, "access"], (c, o) => adminOf(c).users.getAccess({ userId }, o) as Promise<AppAccessSnapshot<string>>, true),
  ),
  /** Every app role with its permission keys, up to 100 (`goauth.app.roles.read`). */
  appRoles: (): Query<AppRole[]> => query(["app", "roles"], (c, o) => adminOf(c).roles.list({ limit: PAGE }, o).then((res) => res.roles)),
  /** Every app permission definition, built-in and declared, up to 100 (`goauth.app.permissions.read`). */
  appPermissions: (): Query<AppPermission[]> =>
    query(["app", "permissions"], (c, o) => adminOf(c).permissions.list({ limit: PAGE }, o).then((res) => res.permissions)),

  /**
   * `/admin/*` data, with the signed-in user's session (or the admin
   * panel's). Lists load go-auth's default page of 20 unless given a `limit`.
   */
  admin: {
    users: (params?: AdminUsersParams): PagedQuery<User> =>
      paged(
        ["admin", "users"],
        params,
        (c, p, o) => adminOf(c).users.list(p, o).then((res) => res.users),
        (c, filters, o) => adminOf(c).users.count(filters, o).then((res) => res.count),
      ),
    user: optional((userId: string): Query<AdminUserDetail> => query(["admin", "user", userId], (c, o) => adminOf(c).users.get({ userId }, o))),
    /** An account's active sessions, up to 100. */
    userSessions: optional(
      (userId: string): Query<Session[]> =>
        query(["admin", "user", userId, "sessions"], (c, o) =>
          adminOf(c).users.sessions.list({ userId, limit: PAGE }, o).then((res) => res.sessions),
        ),
    ),
    userAuditLogs: optional(
      (userId: string, params?: AdminUserAuditLogsParams): PagedQuery<AdminAuditLogEntry> =>
        paged(
          ["admin", "user", userId, "audit"],
          params,
          (c, p, o) => adminOf(c).users.auditLogs.list({ ...p, userId }, o).then((res) => res.events),
          (c, filters, o) => adminOf(c).users.auditLogs.count({ ...filters, userId }, o).then((res) => res.count),
        ),
    ),
    userOrgs: optional(
      (userId: string, params?: AdminUserOrgsParams): PagedQuery<Organization> =>
        paged(
          ["admin", "user", userId, "orgs"],
          params,
          (c, p, o) => adminOf(c).users.orgs.list({ ...p, userId }, o).then((res) => res.orgs),
          (c, filters, o) => adminOf(c).users.orgs.count({ ...filters, userId }, o).then((res) => res.count),
        ),
    ),
    sessions: (params?: AdminSessionsParams): PagedQuery<Session> =>
      paged(
        ["admin", "sessions"],
        params,
        (c, p, o) => adminOf(c).sessions.list(p, o).then((res) => res.sessions),
        (c, filters, o) => adminOf(c).sessions.count(filters, o).then((res) => res.count),
      ),
    auditLogs: (params?: AdminAuditLogsParams): PagedQuery<AdminAuditLogEntry> =>
      paged(
        ["admin", "audit"],
        params,
        (c, p, o) => adminOf(c).auditLogs.list(p, o).then((res) => res.events),
        (c, filters, o) => adminOf(c).auditLogs.count(filters, o).then((res) => res.count),
      ),
    stats: (): Query<AdminStats> => query(["admin", "stats"], (c, o) => adminOf(c).stats.get(o)),
    /** Sign-ups per day in the range, one entry per UTC day. */
    registrations: optional(
      (range: StatsRangeParams): Query<DailyCount[]> =>
        query(["admin", "stats", "registrations", paramsPart(range)], (c, o) =>
          adminOf(c).stats.registrations(range, o).then((res) => res.registrations),
        ),
    ),
    /** Password sign-ins per day in the range, for everyone or one `userId`. */
    logins: optional(
      (range: LoginStatsParams): Query<DailyCount[]> =>
        query(["admin", "stats", "logins", paramsPart(range)], (c, o) => adminOf(c).stats.logins(range, o).then((res) => res.logins)),
    ),
    invites: (params?: AdminInvitesParams): PagedQuery<Invite> =>
      paged(
        ["admin", "invites"],
        params,
        (c, p, o) => adminOf(c).invites.list(p, o).then((res) => res.invites),
        (c, filters, o) => adminOf(c).invites.count(filters, o).then((res) => res.count),
      ),
    orgs: (params?: AdminOrgsParams): PagedQuery<Organization> =>
      paged(
        ["admin", "orgs"],
        params,
        (c, p, o) => adminOf(c).orgs.list(p, o).then((res) => res.orgs),
        (c, filters, o) => adminOf(c).orgs.count(filters, o).then((res) => res.count),
      ),
    org: optional((orgId: string): Query<Organization> => query(["admin", "org", orgId], (c, o) => adminOf(c).orgs.get({ orgId }, o))),
    orgMembers: optional(
      (orgId: string, params?: AdminOrgMembersParams): PagedQuery<OrgMemberDetail> =>
        paged(
          ["admin", "org", orgId, "members"],
          params,
          (c, p, o) => adminOf(c).orgs.members.list({ ...p, orgId }, o).then((res) => res.members),
          (c, filters, o) => adminOf(c).orgs.members.count({ ...filters, orgId }, o).then((res) => res.count),
        ),
    ),
  },
};
