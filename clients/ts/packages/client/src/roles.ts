/**
 * Permission roles and definitions, typed by the generated config: role
 * `permissionKeys` and definition `key`s use the backend's declared keys,
 * and `systemKey` names go-auth's built-in roles.
 */
import type {
  AppAccess as AppAccessData,
  AppLibraryPermissionDefinition as AppLibraryPermissionDefinitionData,
  AppPermission as AppPermissionData,
  AppRole as AppRoleData,
  AppUserRoleResult as AppUserRoleResultData,
  OrgAccess as OrgAccessData,
  OrgLibraryPermissionDefinition as OrgLibraryPermissionDefinitionData,
  OrgPermission as OrgPermissionData,
  OrgMemberRoleResult as OrgMemberRoleResultData,
  OrgPermissionRole as OrgPermissionRoleData,
  OrgRole,
} from "./generated/types.js";
import type { AppLibraryPermissionKey, OrgLibraryPermissionKey } from "./generated/permissions.js";

/**
 * go-auth's built-in app roles, by `systemKey`:
 * - `platform_admin`: every permission; its grants cannot change.
 * - `user`: the default role; its grants can be edited (within what go-auth
 *   allows a baseline role).
 */
export type AppSystemRoleKey = "platform_admin" | "user";

/**
 * go-auth's built-in org roles, by `systemKey`:
 * - `owner`: every permission; its grants cannot change.
 * - `admin` and `member`: their grants can be edited (within what go-auth
 *   allows a baseline role).
 */
export type OrgSystemRoleKey = OrgRole;

/** An app permission role. `K` is the app permission key type of a generated config. */
export type AppRole<K extends string = string> = Omit<AppRoleData, "systemKey" | "permissionKeys"> & {
  /** Set on go-auth's built-in roles only; custom roles have none. */
  systemKey?: AppSystemRoleKey;
  permissionKeys: K[];
};

/** An org permission role. `K` is the org permission key type of a generated config. */
export type OrgPermissionRole<K extends string = string> = Omit<OrgPermissionRoleData, "systemKey" | "permissionKeys"> & {
  /** Set on go-auth's built-in roles only; custom roles have none. */
  systemKey?: OrgSystemRoleKey;
  permissionKeys: K[];
};

/**
 * An installed app permission definition. Declared ones (`isDeclared: true`)
 * have a key of the config's type; a definition the backend no longer
 * declares keeps a plain string key and cannot be granted.
 */
export type AppPermission<K extends string = string> = Omit<AppPermissionData, "key" | "isDeclared"> &
  ({ isDeclared: true; key: K } | { isDeclared: false; key: string });

/** An installed org permission definition, typed like {@link AppPermission}. */
export type OrgPermission<K extends string = string> = Omit<OrgPermissionData, "key" | "isDeclared"> &
  ({ isDeclared: true; key: K } | { isDeclared: false; key: string });

/** The signed-in account's app role and granted keys (`GET /auth/access`); see `AppAccessSnapshot`. */
export type AppAccess<K extends string = string> = Omit<AppAccessData, "role" | "permissionKeys"> & { role: AppRole<K>; permissionKeys: K[] };

/** A member's org role and granted keys; see `OrgAccessSnapshot`. */
export type OrgAccess<K extends string = string> = Omit<OrgAccessData, "role" | "permissionKeys"> & {
  role: OrgPermissionRole<K>;
  permissionKeys: K[];
};

/** A user's app role, from `admin.users.getRole` / `setRole`. */
export type AppUserRoleResult<K extends string = string> = Omit<AppUserRoleResultData, "role"> & { role: AppRole<K> };

/** A member's org role, from `orgs.members.getRole` / `setRole`. */
export type OrgMemberRoleResult<K extends string = string> = Omit<OrgMemberRoleResultData, "role"> & { role: OrgPermissionRole<K> };

/** One of go-auth's built-in app permissions. */
export type AppLibraryPermissionDefinition = Omit<AppLibraryPermissionDefinitionData, "key"> & { key: AppLibraryPermissionKey };

/** One of go-auth's built-in org permissions. */
export type OrgLibraryPermissionDefinition = Omit<OrgLibraryPermissionDefinitionData, "key"> & { key: OrgLibraryPermissionKey };

/** The fields the role helpers read. */
export interface RoleLike {
  systemKey?: string | undefined;
}

/**
 * True for go-auth's built-in roles (`platform_admin` and `user`; `owner`,
 * `admin` and `member` in an org). go-auth refuses to rename, disable or
 * delete them (`role_protected`); only custom roles can change that way.
 */
export function isBuiltInRole(role: RoleLike): boolean {
  return role.systemKey !== undefined;
}

/**
 * True for the full-access roles: `platform_admin`, and `owner` in an org.
 * They hold every permission and their grants cannot be edited; every other
 * role's `permissionKeys` can be set with `roles.setPermissions`.
 */
export function isFullAccessRole(role: RoleLike): boolean {
  return role.systemKey === "platform_admin" || role.systemKey === "owner";
}
