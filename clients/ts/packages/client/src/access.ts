import { endpointOf } from "./endpoints/endpoint.js";
import type { PermissionChecks } from "./types.js";

/** The fields a permission check needs from an app or org access response. */
export interface AccessLike {
  isFullAccess: boolean;
  permissionKeys: readonly string[];
}

/** True when `access` grants `key` (full access grants every key). */
export function hasPermission(access: AccessLike, key: string): boolean {
  return access.isFullAccess || access.permissionKeys.includes(key);
}

/** True when `access` grants every key. */
export function hasAllPermissions(access: AccessLike, keys: readonly string[]): boolean {
  return keys.every((key) => hasPermission(access, key));
}

/** True when `access` grants at least one key. */
export function hasAnyPermission(access: AccessLike, keys: readonly string[]): boolean {
  return keys.some((key) => hasPermission(access, key));
}

/**
 * True when `access` passes the permission check go-auth's route for
 * `method` runs (see `endpointOf(method).permission`): its key, membership
 * for org routes without one, or full access for admin-only routes. A method
 * whose route checks no permission is allowed. Pass the app access (`access.get()`) for app routes and the org's
 * access (`orgs.getAccess()`) for org routes.
 *
 * ```ts
 * const access = await goAuth.access.get();
 * if (canCall(access, goAuth.admin.users.ban)) showBanButton();
 * ```
 *
 * It shapes the UI only: go-auth checks every request, and a handler may
 * check more than its route (a role being assigned, ...).
 *
 * @throws {TypeError} when `method` is not a go-auth client method, or the
 * access is for the other scope (an org's access for an app route).
 */
export function canCall(access: AccessLike, method: unknown): boolean {
  const info = endpointOf(method);
  if (!info) throw new TypeError("@go-auth/client: canCall needs a go-auth client method, such as goAuth.admin.users.ban");
  const permission = info.permission;
  if (!permission) return true;
  const role = (access as { role?: { orgId?: unknown } }).role;
  if (role && typeof role === "object") {
    const scope = typeof role.orgId === "string" ? "org" : "app";
    if (scope !== permission.scope) {
      throw new TypeError(`@go-auth/client: ${info.name} checks an ${permission.scope} permission; pass the ${permission.scope === "org" ? "org's access (orgs.getAccess)" : "app access (access.get)"}`);
    }
  }
  if (permission.key !== null) return hasPermission(access, permission.key);
  // No key: an org route any member may call (an org access is a membership),
  // or an app route for the full-access role only.
  return permission.scope === "org" || access.isFullAccess;
}

/**
 * Adds `can`, `canAll`, `canAny` and `canCall` to an access response. The methods are
 * non-enumerable, so the snapshot still serializes as the server's JSON.
 */
export function withPermissionChecks<T extends AccessLike, K extends string = string>(access: T): T & PermissionChecks<K> {
  // go-auth always sends an array; stay safe against hand-built input.
  const keys = access.permissionKeys ?? [];
  const normalized = { ...access, permissionKeys: keys } as T;
  Object.defineProperties(normalized, {
    can: { value: (key: string) => hasPermission(normalized, key) },
    canAll: { value: (list: readonly string[]) => hasAllPermissions(normalized, list) },
    canAny: { value: (list: readonly string[]) => hasAnyPermission(normalized, list) },
    canCall: { value: (method: unknown) => canCall(normalized, method) },
  });
  return normalized as T & PermissionChecks<K>;
}
