import { endpointOf } from "../endpoints/endpoint.js";
import type { AppAccessSnapshot, OrgAccessSnapshot, PermissionChecks } from "../types.js";

/** The app permission keys a client was typed with (`string` without a generated config). */
export type AppKeyOf<C> = C extends { access: { get(...args: never[]): Promise<AppAccessSnapshot<infer K>> } } ? K : string;

/** The org permission keys a client was typed with (`string` without a generated config). */
export type OrgKeyOf<C> = C extends { orgs: { getAccess(input: { orgId: string }): Promise<OrgAccessSnapshot<infer K>> } } ? K : string;

/** One permission key, or several (all of them by default, any of them with `any`). */
export type PermissionCheck<K extends string> = K | readonly K[];

/** A go-auth client method, for checks by the permission its route requires: `goAuth.admin.users.ban`. */
export type ClientMethod = (...args: never[]) => Promise<unknown>;

/** How several keys combine: every key (the default), or `any: true` for at least one. */
export interface CheckOptions {
  any?: boolean | undefined;
}

/**
 * A permission check against an access value as a framework binding holds
 * it (`goAuthQueries.appAccess()` or `orgAccess(orgId)` in a cache): `true`,
 * `false`, or `undefined` while it loads. An access that failed to load
 * counts as denied rather than guessed.
 */
export function checkPermission(
  state: { readonly data: PermissionChecks<string> | undefined; readonly error: unknown },
  permission: PermissionCheck<string> | ClientMethod,
  options?: CheckOptions,
): boolean | undefined {
  if (state.data) {
    if (typeof permission === "function") return state.data.canCall(permission);
    const keys = typeof permission === "string" ? [permission] : permission;
    return options?.any ? state.data.canAny(keys) : state.data.canAll(keys);
  }
  return state.error !== null && state.error !== undefined ? false : undefined;
}

/**
 * Which access a method's check reads: `"org"` when its route checks an org
 * permission, else `"app"`.
 *
 * @throws {TypeError} for something that is not a go-auth client method.
 */
export function accessScopeOf(method: ClientMethod): "app" | "org" {
  const info = endpointOf(method);
  if (!info) throw new TypeError("@go-auth/client: expected a go-auth client method, such as goAuth.admin.users.ban");
  return info.permission?.scope ?? "app";
}

/**
 * The access a `<Can>`-style check reads: the app access, or one org's.
 * `orgId` given (even `null`, for "no org yet") makes a key check an org
 * check; a method decides by its route.
 *
 * @throws {Error} for a method whose route checks an org permission, without `orgId`.
 */
export function accessTargetOf(check: {
  orgId?: string | null | undefined;
  action?: ClientMethod | undefined;
  hasOrgId: boolean;
}): { scope: "app" } | { scope: "org"; orgId: string | null } {
  const { orgId, action, hasOrgId } = check;
  if (action) {
    if (accessScopeOf(action) === "app") return { scope: "app" };
    if (orgId === undefined) throw new Error(`@go-auth/client: ${endpointOf(action)!.name} checks an org permission; pass orgId`);
    return { scope: "org", orgId };
  }
  return hasOrgId && orgId !== undefined ? { scope: "org", orgId } : { scope: "app" };
}
