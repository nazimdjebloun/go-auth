import type { OrgInvite, OrgMemberView, OrgPermission, OrgPermissionRole, Organization, SessionListResponse } from "@go-auth/client";
import { goAuthQueries, type OrgInvitesParams, type OrgMembersParams, type OrganizationsParams } from "@go-auth/client/resources";
import { usePaged, useResource, type PagedResource, type Resource } from "./resource.js";

export type { OrgInvitesParams, OrgMembersParams, OrganizationsParams };

// The hooks below are `goAuthQueries` (@go-auth/client/resources) as React
// state: the keys, the loaders, the page sizes and the reload rules live
// there, the same for every framework package.

/**
 * One page of the signed-in user's organizations (100 rows unless given a
 * `limit`), and how many there are. Refreshes after `orgs.create`,
 * `update`, `delete`, `leave`, `invites.accept` and member changes.
 */
export function useOrganizations(params?: OrganizationsParams): PagedResource<Organization> {
  return usePaged(goAuthQueries.orgs(params));
}

/** One organization. Pass `null` to skip loading. */
export function useOrganization(orgId: string | null | undefined): Resource<Organization> {
  return useResource(goAuthQueries.org(orgId));
}

/** One page of an organization's members (100 unless given a `limit`), and how many match. Pass `null` to skip loading. */
export function useOrgMembers(orgId: string | null | undefined, params?: OrgMembersParams): PagedResource<OrgMemberView> {
  return usePaged(goAuthQueries.orgMembers(orgId, params));
}

/**
 * One page of an organization's invites (100 unless given a `limit`), and
 * how many match. Needs permission to read invites; pass `null` to skip loading.
 */
export function useOrgInvites(orgId: string | null | undefined, params?: OrgInvitesParams): PagedResource<OrgInvite> {
  return usePaged(goAuthQueries.orgInvites(orgId, params));
}

/**
 * An organization's roles (up to 100). Needs the `orgPermissionManagement`
 * feature and permission to read roles; pass `null` to skip loading.
 */
export function useOrgRoles(orgId: string | null | undefined): Resource<OrgPermissionRole[]> {
  return useResource(goAuthQueries.orgRoles(orgId));
}

/**
 * The signed-in user's sessions and `currentSessionId`. Refreshes after
 * `sessions.*` writes, `password.change` and `twoFactor.enable`.
 */
export function useSessions(): Resource<SessionListResponse> {
  return useResource(goAuthQueries.sessions());
}

/**
 * An organization's permission definitions (up to 100), for a role editor.
 * Needs the `orgPermissionManagement` feature; pass `null` to skip loading.
 */
export function useOrgPermissions(orgId: string | null | undefined): Resource<OrgPermission[]> {
  return useResource(goAuthQueries.orgPermissions(orgId));
}
