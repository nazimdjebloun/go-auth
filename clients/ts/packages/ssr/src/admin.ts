/**
 * The helpers for the admin panel's session (`X-GoAuth-Session: admin`,
 * cookies `goauth_admin_session` / `goauth_admin_refresh`). They work like
 * the app versions in `index.ts`, over `createGoAuthAdminClient`.
 */
import type { FeaturesOf, GoAuthConfig, PermissionKeysOf, User } from "@go-auth/client";
import {
  createGoAuthAdminClient,
  type AdminFeatureFlags,
  type GoAuthAdminClient,
  type GoAuthAdminClientConfig,
} from "@go-auth/client/admin";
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

export { createGoAuthAdminClient };
export type { AdminFeatureFlags, AnyGoAuthAdminClient, GoAuthAdminClient, GoAuthAdminClientConfig } from "@go-auth/client/admin";

type Cfg = GoAuthConfig | undefined;

type AdminBaseConfig<F extends AdminFeatureFlags, C extends Cfg> = Omit<
  GoAuthAdminClientConfig<F, C>,
  "cookies" | "crossTab" | "initialState" | "origin" | "on"
>;

/** {@link getAdminSession}'s options. */
export type AdminReadOnlyOptions<F extends AdminFeatureFlags = {}, C extends Cfg = undefined> = AdminBaseConfig<F, C> & ReadOnlyExtras;

/** {@link createReadOnlyAdminClient}'s options: {@link AdminReadOnlyOptions}, plus `dedupe`. */
export type AdminReadOnlyClientOptions<F extends AdminFeatureFlags = {}, C extends Cfg = undefined> = AdminBaseConfig<F, C> &
  ReadOnlyClientExtras;

/** {@link createServerAdminClient}'s options. */
export type AdminServerClientOptions<F extends AdminFeatureFlags = {}, C extends Cfg = undefined> = AdminBaseConfig<F, C> &
  Pick<GoAuthAdminClientConfig<F, C>, "on"> &
  WritingExtras;

/** {@link refreshAdminSession}'s options. */
export type AdminRefreshSessionOptions<F extends AdminFeatureFlags = {}, C extends Cfg = undefined> = AdminBaseConfig<F, C> &
  WritingExtras &
  ReadOnlyExtras;

type AdminClient<F extends AdminFeatureFlags, C extends Cfg> = GoAuthAdminClient<FeaturesOf<F, C>, PermissionKeysOf<C>>;

const ADMIN: Flavor = {
  create: (config) => createGoAuthAdminClient(config as GoAuthAdminClientConfig),
  cookies: { session: "goauth_admin_session", refresh: "goauth_admin_refresh" },
  configCookies: (config) => ({ session: config?.cookies?.adminSession, refresh: config?.cookies?.adminRefresh }),
  readOnlyName: "createReadOnlyAdminClient",
  writerName: "createServerAdminClient",
};

/** {@link getSession} for the admin panel's session. */
export function getAdminSession<const F extends AdminFeatureFlags = {}, const C extends Cfg = undefined>(
  request: IncomingRequest,
  options: AdminReadOnlyOptions<F, C>,
): Promise<ServerSession<User>> {
  return readSession(ADMIN, request, options) as Promise<ServerSession<User>>;
}

/** {@link createReadOnlyClient} for the admin panel's session: reads only. */
export function createReadOnlyAdminClient<const F extends AdminFeatureFlags = {}, const C extends Cfg = undefined>(
  request: IncomingRequest,
  options: AdminReadOnlyClientOptions<F, C>,
): AdminClient<F, C> {
  return readOnlyClient<AdminClient<F, C>>(ADMIN, request, options);
}

/** {@link createServerClient} for the admin panel's session. */
export function createServerAdminClient<const F extends AdminFeatureFlags = {}, const C extends Cfg = undefined>(
  request: IncomingRequest,
  options: AdminServerClientOptions<F, C>,
): AdminClient<F, C> {
  return serverClient<AdminClient<F, C>>(ADMIN, request, options);
}

/** {@link refreshSession} for the admin panel's session. */
export function refreshAdminSession<const F extends AdminFeatureFlags = {}, const C extends Cfg = undefined>(
  request: IncomingRequest,
  options: AdminRefreshSessionOptions<F, C>,
): Promise<RefreshedSession<User>> {
  return refresh(ADMIN, request, options) as Promise<RefreshedSession<User>>;
}
