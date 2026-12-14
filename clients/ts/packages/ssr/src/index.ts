/**
 * `@go-auth/ssr`: go-auth from a JS server (route handlers, server actions,
 * middleware, server-rendered pages), the foundation framework packages such
 * as `@go-auth/nextjs` build on.
 *
 * - `getSession(request, options)`: who is signed in, read-only.
 * - `createReadOnlyClient(request, options)`: the client for code that cannot
 *   write cookies (a server-rendered page): reads only.
 * - `createServerClient(request, options)`: the full client, with the
 *   browser's cookies forwarded and go-auth's `Set-Cookie` relayed back.
 * - `refreshSession(request, options)`: middleware's session check, which
 *   refreshes an expired session and relays the new cookies.
 * - The same four for the admin panel's session: `getAdminSession`,
 *   `createReadOnlyAdminClient`, `createServerAdminClient`,
 *   `refreshAdminSession`.
 * - `prefetch(client, queries)` with `goAuthQueries`: data for the browser's
 *   data hooks, loaded during the server render.
 *
 * All take web-standard `Request` / `Headers`, so they run in any runtime.
 * Everything from `@go-auth/client` is re-exported.
 */
import {
  createGoAuthClient,
  type FeatureFlags,
  type FeaturesOf,
  type GoAuthClient,
  type GoAuthClientConfig,
  type GoAuthConfig,
  type PermissionKeysOf,
  type UserFor,
} from "@go-auth/client";
import {
  readOnlyClient,
  readSession,
  refresh,
  serverClient,
  type Flavor,
  type IncomingRequest,
  type ReadOnlyClientExtras,
  type ReadOnlyExtras,
  type RefreshedSession,
  type ServerSession,
  type WritingExtras,
} from "./server.js";

export * from "@go-auth/client";
export * from "./admin.js";
export { initialStateOf } from "./server.js";
export { applySetCookies, parseSetCookie, removesCookie, type SetCookie } from "@go-auth/client/cookies";
// Loading the data hooks' queries on the server, for the browser (`<GoAuthData>`).
export {
  goAuthQueries,
  prefetch,
  type PagedQuery,
  type PrefetchedData,
  type PrefetchedEntry,
  type Query,
} from "@go-auth/client/resources";
// The parameters of the list and count methods, for server code that pages
// or filters them (the same types the React data hooks take).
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
  OrgInvitesParams,
  OrgMembersParams,
  OrganizationsParams,
  StatsRangeParams,
} from "@go-auth/client/resources";
export type {
  CookieNames,
  ForwardingOptions,
  HeadersLike,
  IncomingRequest,
  ReadOnlyClientExtras,
  ReadOnlyExtras,
  RefreshedSession,
  ServerSession,
  SetCookieSink,
  WritingExtras,
} from "./server.js";

type BaseConfig<F extends FeatureFlags, C extends GoAuthConfig | undefined> = Omit<
  GoAuthClientConfig<F, C>,
  "cookies" | "crossTab" | "initialState" | "origin" | "on"
>;

/** {@link getSession}'s options: the client options plus cookie names and the visitor's IP. */
export type ReadOnlyOptions<F extends FeatureFlags = {}, C extends GoAuthConfig | undefined = undefined> = BaseConfig<F, C> & ReadOnlyExtras;

/** {@link createReadOnlyClient}'s options: {@link ReadOnlyOptions}, plus `dedupe`. */
export type ReadOnlyClientOptions<F extends FeatureFlags = {}, C extends GoAuthConfig | undefined = undefined> = BaseConfig<F, C> &
  ReadOnlyClientExtras;

/** {@link createServerClient}'s options. */
export type ServerClientOptions<F extends FeatureFlags = {}, C extends GoAuthConfig | undefined = undefined> = BaseConfig<F, C> &
  Pick<GoAuthClientConfig<F, C>, "on"> &
  WritingExtras;

/** {@link refreshSession}'s options. */
export type RefreshSessionOptions<F extends FeatureFlags = {}, C extends GoAuthConfig | undefined = undefined> = BaseConfig<F, C> &
  WritingExtras &
  ReadOnlyExtras;

type Client<F extends FeatureFlags, C extends GoAuthConfig | undefined> = GoAuthClient<FeaturesOf<F, C>, PermissionKeysOf<C>, C>;
type User<F extends FeatureFlags, C extends GoAuthConfig | undefined> = UserFor<FeaturesOf<F, C>>;

const APP: Flavor = {
  create: (config) => createGoAuthClient(config as GoAuthClientConfig),
  cookies: { session: "goauth_session", refresh: "goauth_refresh" },
  configCookies: (config) => ({ session: config?.cookies?.session, refresh: config?.cookies?.refresh }),
  readOnlyName: "createReadOnlyClient",
  writerName: "createServerClient",
};

/**
 * Who is signed in, for code that cannot write cookies (a server-rendered
 * page or layout). Read-only by design: it sends go-auth the session cookie
 * only, never the refresh cookie, so go-auth cannot rotate a token this call
 * could not deliver to the browser.
 *
 * ```ts
 * const { status, user } = await getSession(request, { baseUrl: process.env.GOAUTH_URL!, config: goAuthConfig });
 * if (status === "signedOut") return redirect("/login");
 * ```
 *
 * Resolves `signedIn` with the user, or `signedOut`, `refreshRequired` or
 * `verificationRequired`. Visitors with no session cookie cost no request.
 *
 * @throws {GoAuthNetworkError} when go-auth cannot be reached, and a
 * `GoAuthError` for anything that is not a session answer (a 5xx, ...).
 */
export function getSession<const F extends FeatureFlags = {}, const C extends GoAuthConfig | undefined = undefined>(
  request: IncomingRequest,
  options: ReadOnlyOptions<F, C>,
): Promise<ServerSession<User<F, C>>> {
  return readSession(APP, request, options) as Promise<ServerSession<User<F, C>>>;
}

/**
 * The go-auth client for code that cannot write cookies (a server-rendered
 * page or layout), to read more than the session: organizations, access,
 * ... It sends the session cookie only, so go-auth never refreshes (and
 * rotates) a session through it, and it rejects writes.
 *
 * ```ts
 * const goAuth = createReadOnlyClient(request, { baseUrl: process.env.GOAUTH_URL!, config: goAuthConfig });
 * const access = await goAuth.orgs.getAccess({ orgId });
 * if (!access.can("projects.manage")) return notFound();
 * ```
 *
 * An expired session rejects with a `session_expired` error: check
 * {@link getSession} first, or run {@link refreshSession} in middleware.
 * Create one per request: it holds that visitor's cookie. With `dedupe`,
 * identical reads through it cost one request.
 */
export function createReadOnlyClient<const F extends FeatureFlags = {}, const C extends GoAuthConfig | undefined = undefined>(
  request: IncomingRequest,
  options: ReadOnlyClientOptions<F, C>,
): Client<F, C> {
  return readOnlyClient<Client<F, C>>(APP, request, options);
}

/**
 * The go-auth client for one incoming request, in code that can write
 * cookies: route handlers, server actions, middleware. It sends the
 * browser's cookies and relays every `Set-Cookie` go-auth answers with
 * (a sign-in, a refreshed session) to `setCookie`.
 *
 * ```ts
 * export async function POST(request: Request) {
 *   const headers = new Headers();
 *   const goAuth = createServerClient(request, { baseUrl: process.env.GOAUTH_URL!, config: goAuthConfig, setCookie: headers });
 *   const { orgs } = await goAuth.orgs.list();
 *   return Response.json(orgs, { headers });
 * }
 * ```
 *
 * Create one per request: it holds that visitor's cookies.
 */
export function createServerClient<const F extends FeatureFlags = {}, const C extends GoAuthConfig | undefined = undefined>(
  request: IncomingRequest,
  options: ServerClientOptions<F, C>,
): Client<F, C> {
  return serverClient<Client<F, C>>(APP, request, options);
}

/**
 * Middleware's session check: who is signed in, refreshing an expired
 * session on the way. go-auth's new cookies go to `setCookie`, and the
 * result's `cookie` is the `Cookie` header the rest of this request must use.
 *
 * ```ts
 * const headers = new Headers();
 * const result = await refreshSession(request, { baseUrl, config: goAuthConfig, setCookie: headers });
 * if (result.status === "signedOut") return redirect("/login", { headers });
 * // hand result.cookie to the page, and `headers` to the browser
 * ```
 *
 * Resolves `signedIn`, `signedOut` or `verificationRequired`, never
 * `refreshRequired`. One request to go-auth when the visitor has a session
 * or refresh cookie, none otherwise.
 *
 * @throws {GoAuthNetworkError} when go-auth cannot be reached, and a
 * `GoAuthError` for anything that is not a session answer (a 5xx, ...).
 */
export function refreshSession<const F extends FeatureFlags = {}, const C extends GoAuthConfig | undefined = undefined>(
  request: IncomingRequest,
  options: RefreshSessionOptions<F, C>,
): Promise<RefreshedSession<User<F, C>>> {
  return refresh(APP, request, options) as Promise<RefreshedSession<User<F, C>>>;
}
