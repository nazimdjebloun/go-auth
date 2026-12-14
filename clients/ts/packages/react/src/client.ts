import {
  createGoAuthClient as createCoreClient,
  type AppAccessSnapshot,
  type AuthState,
  type FeatureFlags,
  type FeaturesOf,
  type GoAuthClient,
  type GoAuthClientConfig,
  type GoAuthConfig,
  type OrgAccessSnapshot,
  type PermissionKeysOf,
  type UserOf,
} from "@go-auth/client";
import {
  createGoAuthAdminClient as createCoreAdminClient,
  type AdminFeatureFlags,
  type GoAuthAdminClient,
  type GoAuthAdminClientConfig,
} from "@go-auth/client/admin";
import { checkPermission, goAuthQueries } from "@go-auth/client/resources";
import {
  makeCan,
  type CanProps,
  useAppAccessOf,
  useOrgAccessOf,
  type AppKeyOf,
  type CheckOptions,
  type ClientMethod,
  type OrgKeyOf,
  type PermissionCheck,
} from "./access.js";
import { useAuthState, type AnyClient } from "./context.js";
import { useResource, type Resource } from "./resource.js";
import type { ReactElement } from "react";

/** A client: something with an auth store. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- any user type: the constraint only needs a store
type HasStore = { store: { getSnapshot(): AuthState<any> } };

/** The auth state a client's store holds. */
export type AuthStateOf<C extends HasStore> = ReturnType<C["store"]["getSnapshot"]>;

/** Hooks every client gets: typed by the client, so they need no type arguments. */
export interface SessionHooks<C extends HasStore> {
  /**
   * The auth state, re-rendering when it changes:
   *
   * ```tsx
   * const { user, isLoading, isAuthenticated } = goAuth.useAuth();
   * if (isLoading) return <Spinner />;
   * if (!isAuthenticated) return <SignInLink />;
   * return <p>Hi {user.name}</p>;
   * ```
   *
   * `isLoading` and `isAuthenticated` narrow `user` and `session` the way
   * `status` does. `status` also reports a sign-in waiting for a code
   * (`twoFactorRequired`, `verificationRequired`), `notice` why a step ended
   * without a session, and `error` a failed session load.
   */
  useAuth(): AuthStateOf<C>;
  /**
   * The signed-in user, for components that only render signed in (inside
   * `<AuthGate>`): no `null` check needed.
   *
   * @throws {Error} when nobody is signed in.
   */
  useUser(): UserOf<C>;
  /**
   * Another account's app role and effective permissions, with `can()`
   * (`goauth.app.roles.read`; needs `appPermissionManagement`). Pass it as
   * `access` to `admin.users.setRole`. `null` skips loading.
   */
  useUserAppAccess(userId: string | null | undefined): Resource<AppAccessSnapshot<AppKeyOf<C>>>;
}

/** Permission hooks of the app client, typed with the generated config's keys. */
export interface AccessHooks<C> {
  /**
   * The signed-in user's app role and what it allows, with `can()`.
   * `isFullAccess` is true for go-auth's protected `admin` role. Needs the
   * `appPermissions` feature. It shapes the UI only: go-auth checks every request.
   */
  useAppAccess(): Resource<AppAccessSnapshot<AppKeyOf<C>>>;
  /**
   * Whether the signed-in user's app role grants `permission`: `true`,
   * `false`, or `undefined` while loading. A failed access load counts as `false`.
   *
   * ```tsx
   * const canBan = goAuth.useCan("goauth.app.users.ban");
   * const isOperator = goAuth.useCan(["goauth.app.users.read", "goauth.app.roles.read"], { any: true });
   * const canListOrgs = goAuth.useCan(goAuth.admin.orgs.list); // what go-auth's route requires
   * ```
   *
   * A client method is checked by the permission its route requires; use
   * `useOrgCan` for a method whose route checks an org permission.
   */
  useCan(permission: PermissionCheck<AppKeyOf<C>> | ClientMethod, options?: CheckOptions): boolean | undefined;
  /** Your role in an organization and what it allows, with `can()`. Needs `orgPermissions`; `null` skips loading. */
  useOrgAccess(orgId: string | null | undefined): Resource<OrgAccessSnapshot<OrgKeyOf<C>>>;
  /** Whether your role in `orgId` grants `permission`, like `useCan`. `null` leaves it `undefined`. */
  useOrgCan(orgId: string | null | undefined, permission: PermissionCheck<OrgKeyOf<C>> | ClientMethod, options?: CheckOptions): boolean | undefined;
  /**
   * A member's org role and effective permissions, with `can()`. Needs
   * `orgPermissionManagement`; `null` for either id skips loading.
   */
  useOrgMemberAccess(orgId: string | null | undefined, userId: string | null | undefined): Resource<OrgAccessSnapshot<OrgKeyOf<C>>>;
  /**
   * `<Can>` for this client, with keys checked against the generated config:
   *
   * ```tsx
   * <goAuth.Can orgId={orgId} permission="projects.manage">...</goAuth.Can>
   * ```
   *
   * Use the package's `<Can>` from a Server Component (this one is a
   * property of the client object, which only client code holds).
   */
  Can(props: CanProps<AppKeyOf<C>, OrgKeyOf<C>>): ReactElement | null;
}

/** The app client with its React hooks. */
export type GoAuthReactClient<C extends HasStore> = C & SessionHooks<C> & AccessHooks<C>;

/** The admin-panel client with its React hooks. */
export type GoAuthReactAdminClient<C extends HasStore> = C & SessionHooks<C>;

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- the client's user type is attached by the caller's type
function sessionHooks(client: AnyClient): SessionHooks<any> {
  return {
    useAuth: () => useAuthState(client),
    useUser() {
      const state = useAuthState(client);
      if (!state.isAuthenticated) throw new Error("@go-auth/react: useUser() needs a signed-in user; render it inside <AuthGate>");
      return state.user;
    },
    useUserAppAccess: (userId) => useResource(goAuthQueries.userAppAccess(userId), client),
  };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- the client's permission keys are attached by the caller's type
function accessHooks(client: AnyClient): AccessHooks<any> {
  return {
    Can: makeCan(client),
    useAppAccess: () => useAppAccessOf(client),
    useCan: (permission, options) => checkPermission(useAppAccessOf(client), permission, options),
    useOrgAccess: (orgId) => useOrgAccessOf(orgId, client),
    useOrgCan: (orgId, permission, options) => checkPermission(useOrgAccessOf(orgId, client), permission, options),
    useOrgMemberAccess: (orgId, userId) => useResource(goAuthQueries.orgMemberAccess(orgId, userId), client),
  };
}

/**
 * Creates the go-auth client with its React hooks attached. It is the
 * `@go-auth/client` client (same config, same methods) plus `use*` hooks
 * typed by your generated config, so no hook needs a type argument:
 *
 * ```ts
 * // lib/go-auth.ts
 * import { createGoAuthClient } from "@go-auth/react";
 * import { goAuthConfig } from "./go-auth.config";
 *
 * export const goAuth = createGoAuthClient({ baseUrl: "/api", config: goAuthConfig });
 *
 * // in a component
 * const { user } = goAuth.useAuth();
 * const canManage = goAuth.useOrgCan(orgId, "projects.manage"); // a typo fails to compile
 * ```
 *
 * Render `<GoAuthProvider client={goAuth}>` once at the root: it loads the
 * session, and the data hooks, `useAction` and the components use its client.
 */
export function createGoAuthClient<const F extends FeatureFlags = {}, const C extends GoAuthConfig | undefined = undefined>(
  config: GoAuthClientConfig<F, C>,
): GoAuthReactClient<GoAuthClient<FeaturesOf<F, C>, PermissionKeysOf<C>, C>> {
  const client = createCoreClient(config) as unknown as AnyClient;
  return Object.assign(client, sessionHooks(client), accessHooks(client)) as never;
}

/**
 * Creates the admin-panel client (`@go-auth/client/admin`) with its React
 * hooks attached. Its administration methods live under `.admin`, like the
 * app client's, so the same data hooks work with either.
 */
export function createGoAuthAdminClient<const F extends AdminFeatureFlags = {}, const C extends GoAuthConfig | undefined = undefined>(
  config: GoAuthAdminClientConfig<F, C>,
): GoAuthReactAdminClient<GoAuthAdminClient<FeaturesOf<F, C>, PermissionKeysOf<C>>> {
  const client = createCoreAdminClient(config) as unknown as AnyClient;
  return Object.assign(client, sessionHooks(client)) as never;
}
