/**
 * `@go-auth/client/admin`: the admin-panel client. It sends
 * `X-GoAuth-Session: admin` on every request, so its session, cookies and
 * CSRF token are separate from the app client's, and both can run side by
 * side in one browser.
 */
import type { AdminNamespace, BoundTree, ClientBase, EndpointMethods, FeaturesOf, PermissionKeysOf } from "./client.js";
import type { GoAuthConfig } from "./config.js";
import { createCore, type CoreConfig } from "./core.js";
import type { PermissionKeys } from "./endpoints/signatures.js";
import { bindTree } from "./endpoints/tree.js";
import type { At } from "./endpoints/types.js";
import { enabledFeatures, type Feature, type FeatureFlags } from "./features.js";
import { endpoints } from "./generated/endpoints.js";
import type { User } from "./generated/types.js";
import { createPendingApi } from "./pending.js";
import type { InitialAuthState } from "./store/index.js";

/** Features that change the admin client's shape. */
export type AdminFeatureFlags = {
  readonly invites?: boolean;
  readonly organizations?: boolean;
  readonly appPermissionManagement?: boolean;
};

export interface GoAuthAdminClientConfig<F extends AdminFeatureFlags = AdminFeatureFlags, C extends GoAuthConfig | undefined = undefined>
  extends CoreConfig<User> {
  /**
   * The backend's generated config (see `GoAuthConfig`), the same file the
   * app client takes: it sets the features and types app permission keys.
   */
  config?: C | undefined;
  /** Features the backend has turned off, for clients without a generated `config`. */
  features?: F | undefined;
  initialState?: InitialAuthState<User> | undefined;
}

type Methods<F extends FeatureFlags, P extends PermissionKeys> = EndpointMethods<F, P>;
type Group<F extends FeatureFlags, P extends PermissionKeys, K extends string> = At<Methods<F, P>, K>;

/** The signed-in admin's own account. */
export interface AdminAccountApi<F extends FeatureFlags = {}, P extends PermissionKeys = PermissionKeys> {
  readonly password: Pick<Group<F, P, "password">, "change" & keyof Group<F, P, "password">>;
  /** The admin's own sessions. */
  readonly sessions: Group<F, P, "sessions">;
}

export type GoAuthAdminClient<F extends FeatureFlags = {}, P extends PermissionKeys = PermissionKeys> = ClientBase<User> & {
  /** `signIn.email` calls `POST /auth/admin/login`, which always requires an emailed code. */
  readonly signIn: At<Group<F, P, "admin">, "signIn">;
  /** Ends the admin session. */
  readonly signOut: Group<F, P, "signOut">;
  /** `GET /auth/me` for the admin session. Also refreshes the store. */
  readonly getSession: Group<F, P, "getSession">;
  readonly twoFactor: Pick<Group<F, P, "twoFactor">, ("verify" | "resend") & keyof Group<F, P, "twoFactor">>;
  readonly account: AdminAccountApi<F, P>;
  /**
   * The administration routes, the same namespace as the app client's
   * `goAuth.admin`, so code (and `@go-auth/react` hooks) written for one
   * works with the other: `adminClient.admin.users.list()`.
   */
  readonly admin: AdminNamespace<F, P>;
};

/** Any admin client, whatever its features. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- any instantiation: matches every admin client whatever its features and keys
export type AnyGoAuthAdminClient = GoAuthAdminClient<any, any>;

/**
 * Creates the admin-panel client.
 *
 * ```ts
 * const admin = createGoAuthAdminClient({ baseUrl: "/api", config: goAuthConfig });
 * await admin.signIn.email({ email, password }); // step: "two_factor"
 * await admin.pending.verify(code);
 * const { users } = await admin.admin.users.list({ limit: 50 });
 * ```
 */
export function createGoAuthAdminClient<const F extends AdminFeatureFlags = {}, const C extends GoAuthConfig | undefined = undefined>(
  config: GoAuthAdminClientConfig<F, C>,
): GoAuthAdminClient<FeaturesOf<F, C>, PermissionKeysOf<C>> {
  const core = createCore<User>(config, "admin", config.config?.cookies);
  const features = enabledFeatures(config.config?.features ?? config.features ?? {});
  const tree: BoundTree = bindTree(core.ctx, endpoints, (feature: Feature) => !features[feature]);
  const { signIn, ...admin } = tree["admin"] as BoundTree;
  const twoFactor = { verify: tree["twoFactor"].verify, resend: tree["twoFactor"].resend };
  const client = {
    store: core.store,
    events: core.events,
    key: core.key,
    signIn,
    signOut: tree["signOut"],
    getSession: tree["getSession"],
    twoFactor,
    pending: createPendingApi(core.ctx, { twoFactor }),
    account: { password: { change: tree["password"].change }, sessions: tree["sessions"] },
    admin,
    request: core.request,
    fetch: core.fetch,
    dispose: core.dispose,
  };
  return client as unknown as GoAuthAdminClient<FeaturesOf<F, C>, PermissionKeysOf<C>>;
}

export * from "./index.js";
