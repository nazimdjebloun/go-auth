import type { ReactNode } from "react";
import type { AppAccessSnapshot, OrgAccessSnapshot } from "@go-auth/client";
import {
  accessTargetOf,
  checkPermission,
  goAuthQueries,
  type AppKeyOf,
  type CheckOptions,
  type ClientMethod,
  type OrgKeyOf,
  type PermissionCheck,
} from "@go-auth/client/resources";
import type { AnyClient } from "./context.js";
import { useResource, type Resource } from "./resource.js";

export type { AppKeyOf, CheckOptions, ClientMethod, OrgKeyOf, PermissionCheck };

/** The signed-in user's app access (`goAuthQueries.appAccess()`). */
export function useAppAccessOf(client?: AnyClient): Resource<AppAccessSnapshot<string>> {
  return useResource(goAuthQueries.appAccess(), client);
}

/** The signed-in user's access in an org (`goAuthQueries.orgAccess(orgId)`); `null` skips loading. */
export function useOrgAccessOf(orgId: string | null | undefined, client?: AnyClient): Resource<OrgAccessSnapshot<string>> {
  return useResource(goAuthQueries.orgAccess(orgId), client);
}

interface CanBaseProps extends CheckOptions {
  /** Shown when the permission is denied. Nothing is shown while access loads. */
  fallback?: ReactNode;
  children?: ReactNode;
}

/**
 * {@link Can}'s props: app keys, org keys with `orgId`, or a client method
 * as `action` (with `orgId` when its route checks an org permission). `App`
 * and `Org` are the permission keys (`goAuth.Can` types them by the config).
 */
export type CanProps<App extends string = string, Org extends string = string> = CanBaseProps &
  (
    | { orgId?: undefined; permission: PermissionCheck<App>; action?: undefined }
    | { orgId: string | null; permission: PermissionCheck<Org>; action?: undefined }
    | { orgId?: string | null | undefined; action: ClientMethod; permission?: undefined }
  );

/**
 * Builds the `<Can>` component: over the provider's client, or over `bound`
 * (the one attached to a client as `goAuth.Can`).
 */
export function makeCan<App extends string = string, Org extends string = string>(bound?: AnyClient) {
  function Can(props: CanProps<App, Org>) {
    const { orgId, permission, action, any, fallback = null, children } = props;
    const target = accessTargetOf({ orgId, action, hasOrgId: "orgId" in props });
    // Both are always called (hook order); the unused one is skipped with a `null` query.
    const app = useResource(target.scope === "app" ? goAuthQueries.appAccess() : null, bound);
    const org = useResource(target.scope === "org" ? goAuthQueries.orgAccess(target.orgId) : null, bound);
    const allowed = checkPermission(target.scope === "org" ? org : app, action ?? (permission as PermissionCheck<string>), { any });
    if (allowed === undefined) return null;
    return <>{allowed ? children : fallback}</>;
  }
  return Can;
}
