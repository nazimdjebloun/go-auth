import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, expectTypeOf, test } from "vitest";
import { apiSurface } from "../../../../tools/api-surface.js";
import * as main from "../../src/index.js";
import * as adminEntry from "../../src/admin.js";
import * as cookiesEntry from "../../src/cookies.js";
import * as resourcesEntry from "../../src/resources/index.js";
import * as testingEntry from "../../src/testing.js";
import type {
  AppAccessSnapshot,
  GoAuthClient,
  ListMembersResult,
  ListOrgInvitesResult,
  ListUserOrgsResult,
  OrgAccessSnapshot,
  OrgMemberRoleResult,
  SessionListResponse,
} from "../../src/index.js";
import type { AdminListAuditLogsResult, AdminListUsersResult, BulkUserActionResult, GoAuthAdminClient } from "../../src/admin.js";

test("runtime exports of the main entry", () => {
  expect(Object.keys(main).sort()).toEqual([
    "GO_AUTH_VERSION",
    "GoAuthError",
    "GoAuthFeatureDisabledError",
    "GoAuthNetworkError",
    "authStateOf",
    "canCall",
    "createGoAuthClient",
    "endpointOf",
    "errorMessage",
    "hasAllPermissions",
    "hasAnyPermission",
    "hasPermission",
    "isBuiltInRole",
    "isFeatureDisabled",
    "isFullAccessRole",
    "isGoAuthError",
    "isNetworkError",
    "isNotInitialized",
    "isRateLimited",
    "isReauthenticationRequired",
    "isRevisionMismatch",
    "isSessionLost",
    "orgSlug",
    "safeRedirect",
    "signOutMessage",
    "validatePassword",
    "withPermissionChecks",
  ]);
});

test("runtime exports of the resources entry", () => {
  expect(Object.keys(resourcesEntry).sort()).toEqual([
    "FORGET_AFTER_MS",
    "IDLE",
    "LOADING",
    "PAGE",
    "REVALIDATE_AFTER_MS",
    "ResourceCache",
    "accessScopeOf",
    "accessTargetOf",
    "changesOf",
    "checkPermission",
    "filtersOf",
    "goAuthQueries",
    "keyHash",
    "keyStartsWith",
    "ownChangesOf",
    "pagedState",
    "paramsPart",
    "prefetch",
    "prefetchedValue",
    "resourceActive",
    "resourceCacheOf",
  ]);
});

test("runtime exports of the cookies entry", () => {
  expect(Object.keys(cookiesEntry).sort()).toEqual([
    "applySetCookies",
    "formatCookieHeader",
    "parseCookieHeader",
    "parseSetCookie",
    "readSetCookies",
    "removesCookie",
  ]);
});

test("runtime exports of the testing entry", () => {
  expect(Object.keys(testingEntry).sort()).toEqual([
    "apiError",
    "json",
    "meResponse",
    "mockFetch",
    "resourceConformance",
    "signedIn",
    "signedOut",
    "testOrganization",
    "testSession",
    "testUser",
  ]);
});

test("the admin entry adds only the admin client", () => {
  const extra = Object.keys(adminEntry).filter((k) => !(k in main));
  expect(extra).toEqual(["createGoAuthAdminClient"]);
});

// Apps must be able to name what every method returns without reaching into
// GoAuthSchema; these fail to compile when an export goes missing.
function typeChecks(c: GoAuthClient, a: GoAuthAdminClient) {
  expectTypeOf(c.orgs.list).returns.resolves.toEqualTypeOf<ListUserOrgsResult>();
  expectTypeOf(c.orgs.members.list).returns.resolves.toEqualTypeOf<ListMembersResult>();
  expectTypeOf(c.orgs.invites.list).returns.resolves.toEqualTypeOf<ListOrgInvitesResult>();
  expectTypeOf(c.orgs.getAccess).returns.resolves.toEqualTypeOf<OrgAccessSnapshot>();
  expectTypeOf(c.orgs.members.getRole).returns.resolves.toEqualTypeOf<OrgMemberRoleResult>();
  expectTypeOf(c.sessions.list).returns.resolves.toEqualTypeOf<SessionListResponse>();
  expectTypeOf(c.access.get).returns.resolves.toEqualTypeOf<AppAccessSnapshot>();
  expectTypeOf(a.admin.users.list).returns.resolves.toEqualTypeOf<AdminListUsersResult>();
  expectTypeOf(a.admin.auditLogs.list).returns.resolves.toEqualTypeOf<AdminListAuditLogsResult>();
  expectTypeOf(a.admin.users.bulkBan).returns.resolves.toEqualTypeOf<BulkUserActionResult>();
  expectTypeOf(a.admin.users.orgs.list).returns.resolves.toEqualTypeOf<ListUserOrgsResult>();
  expectTypeOf(a.admin.users.auditLogs.list).returns.resolves.toEqualTypeOf<AdminListAuditLogsResult>();
  expectTypeOf(a.account.sessions.list).returns.resolves.toEqualTypeOf<SessionListResponse>();
}
void typeChecks;

/**
 * The public type surface as shipped (.d.ts). Any change to an exported type
 * shows up in this snapshot's diff, so breaking changes are deliberate:
 * review it, then update with `vitest -u`.
 */
test("public type surface", async () => {
  const { surface, errors } = apiSurface(join(dirname(fileURLToPath(import.meta.url)), "../.."));
  expect(errors).toEqual([]);
  await expect(surface).toMatchFileSnapshot("./__snapshots__/public-api.d.ts.snap");
}, 60_000);
