import type { AppPermissionKeyOf, GoAuthConfig, OrgPermissionKeyOf, ProviderOf } from "./config.js";
import { createCore, type AppRequest, type AuthEventsApi, type ClientKey, type CoreConfig, type FetchFunction } from "./core.js";
import type { PermissionKeys, ProviderKey } from "./endpoints/signatures.js";
import { bindTree } from "./endpoints/tree.js";
import type { At, ClientOf, EndpointTree } from "./endpoints/types.js";
import { enabledFeatures, type Feature, type FeatureFlags, type IsEnabled } from "./features.js";
import { endpoints } from "./generated/endpoints.js";
import type { User } from "./generated/types.js";
import { validatePassword } from "./helpers.js";
import { createOAuthHelpers, type OAuthHelpers, type OAuthUrlMethods } from "./oauth.js";
import { createPendingApi, type PendingStepApi, type PendingStepMethods } from "./pending.js";
import type { AuthState, AuthStore, InitialAuthState } from "./store/index.js";
import type { UserFor } from "./types.js";

export type { PermissionKeys } from "./endpoints/signatures.js";

export interface GoAuthClientConfig<F extends FeatureFlags = FeatureFlags, C extends GoAuthConfig | undefined = undefined>
  extends CoreConfig<UserFor<FeaturesOf<F, C>>> {
  /**
   * The backend's go-auth config, generated from its Go `Describe()` output
   * (see {@link GoAuthConfig}). It sets `features` and types every permission
   * check with the backend's declared keys, so nothing is written by hand.
   */
  config?: C | undefined;
  /**
   * Features the backend has turned off, for clients without a generated
   * `config` (which already carries them). Every feature defaults to enabled;
   * a `false` removes its methods from the client's types and makes them
   * reject locally with `GoAuthFeatureDisabledError`.
   */
  features?: F | undefined;
  /**
   * The session the server already loaded (for example in a Next.js layout).
   * When given, the store starts settled and `store.init()` makes no request.
   * A client created once can use `store.hydrate()` instead.
   */
  initialState?: InitialAuthState<UserFor<FeaturesOf<F, C>>> | undefined;
}

/** The feature flags a client uses: the generated config's, else the declared ones. */
export type FeaturesOf<F extends FeatureFlags, C> = C extends GoAuthConfig ? C["features"] : F;

/** The permission keys and provider names of a generated config (any string without one). */
export type PermissionKeysOf<C> = { app: AppPermissionKeyOf<C>; org: OrgPermissionKeyOf<C>; provider: ProviderOf<C> };

/** The endpoint methods of a client with features `F` and keys `P`, in the generated tree's shape. */
export type EndpointMethods<F extends FeatureFlags = {}, P extends PermissionKeys = PermissionKeys> = ClientOf<
  EndpointTree,
  { readonly user: UserFor<F>; readonly keys: P; readonly features: F }
>;

/**
 * go-auth's administration routes (`/admin/*`). On the app client they are
 * called with the signed-in user's own session, and go-auth checks the
 * user's app role on every call: the protected `admin` role may call
 * everything, and a custom role only what it grants
 * (`goauth.app.users.read`, `goauth.app.roles.assign`, ...). A call the role
 * does not allow fails with `forbidden`. `orgs`, `users.orgs` and
 * `permissions.library` are for the protected admin only.
 */
export type AdminNamespace<F extends FeatureFlags = {}, P extends PermissionKeys = PermissionKeys> = Omit<
  At<EndpointMethods<F, P>, "admin">,
  "signIn"
>;

type When<C, T> = C extends true ? T : unknown;

/** What every client has besides its endpoint methods. */
export interface ClientBase<U> {
  /**
   * The current auth state for code outside a framework: `getSnapshot()`,
   * `subscribe()`, `init()` (loads the session), `reload()`, `revalidate()`, `hydrate()`.
   * React apps use `@go-auth/react` instead.
   */
  readonly store: AuthStore<U>;
  /**
   * The emailed-code step sign-in is waiting on (two-factor, email
   * verification, OAuth invitation): `pending.verify(code)`, `resend()`,
   * `cancel()`. See {@link PendingStepApi}.
   */
  readonly pending: PendingStepApi<U>;
  /**
   * Events: `signedIn`, `signedOut`, `userChanged`, `sessionChanged`,
   * `requestError`, `changed` (a write succeeded). `on` returns an
   * unsubscribe function. The config's `on` adds listeners at creation.
   */
  readonly events: AuthEventsApi<U>;
  /** Identifies this client in cache keys: `["go-auth", "app" | "admin", baseUrl]`. */
  readonly key: ClientKey;
  /**
   * Calls one of your own routes behind go-auth's middleware with the same
   * CSRF handling, cookies and error decoding, and lets a session-lost error
   * sign the store out. `path` is below `baseUrl`, or an absolute URL.
   * `changes` names the go-auth data the request changes, so hooks reload it.
   *
   * ```ts
   * const projects = await goAuth.request<Project[]>({ method: "GET", path: "/projects" });
   * ```
   */
  request<T = unknown>(spec: AppRequest): Promise<T>;
  /**
   * `fetch` with go-auth's CSRF, cookie and session handling, for bodies and
   * responses that are not JSON (uploads, downloads) and for libraries that
   * take a `fetch` (openapi-fetch, ky, tRPC). The URL is used as given, not
   * below `baseUrl`; only requests to go-auth's origin get its credentials.
   * The body goes as given and the `Response` comes back unread, error
   * statuses included. A rejected CSRF token is renewed and the request sent
   * again, unless its body is a stream.
   *
   * ```ts
   * const res = await goAuth.fetch("/api/avatar", { method: "POST", body: formData });
   * const api = createClient<paths>({ baseUrl: "/api", fetch: goAuth.fetch });
   * ```
   */
  readonly fetch: FetchFunction;
  /** Closes the cross-tab channel and drops every listener. */
  dispose(): void;
}

/**
 * The client for one go-auth backend: one method per go-auth route, grouped
 * as the routes are (`goAuth.orgs.members.list`), with the methods of a
 * turned-off feature left out. `P` types permission checks and providers.
 */
export type GoAuthClient<
  F extends FeatureFlags = {},
  P extends PermissionKeys = PermissionKeys,
  C extends GoAuthConfig | undefined = GoAuthConfig | undefined,
> = Omit<EndpointMethods<F, P>, "admin"> &
  ClientBase<UserFor<F>> & {
    /**
     * Administration with the signed-in user's session, allowed by their app
     * role: `goAuth.admin.users.list()`. See {@link AdminNamespace}.
     */
    readonly admin: AdminNamespace<F, P>;
    /** The features in use, every one `true` unless the config turned it off. */
    readonly features: Readonly<Record<Feature, boolean>>;
    /**
     * The generated config the client was created with, or `undefined`: the
     * sign-in policy (`config.authentication.oauthProviders` for sign-in
     * buttons, `publicRegistration` for a sign-up link, ...) without a second
     * import.
     */
    readonly config: C;
    /**
     * The message go-auth would reject `password` with, or `null`: the
     * generated config's password policy, checked in the browser. Always
     * `null` without a config that carries the policy. See `validatePassword`.
     */
    validatePassword(password: string): string | null;
  } & When<IsEnabled<F, "oauth">, { readonly oauth: OAuthHelpers<ProviderKey<P>> }>;

/** Any app client, whatever its features; for framework providers and hooks. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- any instantiation: matches every client whatever its features, keys and config
export type AnyGoAuthClient = GoAuthClient<any, any, any>;

/** The user type of a client (or admin client): `UserOf<typeof goAuth>`. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- any user type: the constraint only needs a store
export type UserOf<C extends { store: { getSnapshot(): AuthState<any> } }> = NonNullable<
  Extract<ReturnType<C["store"]["getSnapshot"]>, { status: "signedIn" }>["user"]
>;

/** The bound tree as the runtime sees it: groups of methods. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- the bound tree before it is typed by ClientOf
export type BoundTree = { readonly [key: string]: any };

/**
 * Creates a client for go-auth's browser HTTP API.
 *
 * ```ts
 * import { goAuthConfig } from "./go-auth.config"; // generated from the backend
 *
 * export const goAuth = createGoAuthClient({
 *   baseUrl: "/api",
 *   config: goAuthConfig,
 *   on: { signedOut: ({ reason }) => { ... } },
 * });
 *
 * await goAuth.signIn.email({ email, password });
 * ```
 */
export function createGoAuthClient<const F extends FeatureFlags = {}, const C extends GoAuthConfig | undefined = undefined>(
  config: GoAuthClientConfig<F, C>,
): GoAuthClient<FeaturesOf<F, C>, PermissionKeysOf<C>, C> {
  const core = createCore<User>(config as CoreConfig<User>, "app", config.config?.cookies);
  const features = enabledFeatures(config.config?.features ?? config.features ?? {});
  const off = (feature: Feature) => !features[feature];

  const { admin, oauth, ...methods }: BoundTree = bindTree(core.ctx, endpoints, off);
  const { signIn: _adminSignIn, ...adminNamespace } = admin as BoundTree;
  const urls = oauth as OAuthUrlMethods & Pick<PendingStepMethods, "verifyInvite">;

  const client = {
    ...methods,
    admin: adminNamespace,
    oauth: { ...oauth, ...createOAuthHelpers(core.ctx.fx, urls) },
    store: core.store,
    events: core.events,
    key: core.key,
    features,
    config: config.config,
    validatePassword: (password: string) => validatePassword(password, config.config?.authentication.passwordPolicy),
    pending: createPendingApi(core.ctx, {
      twoFactor: methods["twoFactor"],
      email: methods["email"],
      verifyInvite: off("oauth") ? undefined : urls.verifyInvite,
    }),
    request: core.request,
    fetch: core.fetch,
    dispose: core.dispose,
  };
  return client as unknown as GoAuthClient<FeaturesOf<F, C>, PermissionKeysOf<C>, C>;
}
