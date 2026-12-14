import { describe, expect, expectTypeOf, test } from "vitest";
import {
  createGoAuthClient,
  GoAuthError,
  GoAuthFeatureDisabledError,
  type AppLibraryPermissionKey,
  type AppUserRoleResult,
  type ChangedEvent,
  type GoAuthConfig,
} from "../../src/index.js";
import { apiError, json, mockFetch, USER } from "./mock.js";

const ROLE = {
  id: "r1",
  slug: "support",
  name: "Support",
  description: "",
  isEnabled: true,
  revision: 3,
  permissionKeys: ["goauth.app.users.read"],
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-01T00:00:00Z",
};

describe("goAuth.admin", () => {
  test("uses the app session: no X-GoAuth-Session header", async () => {
    const m = mockFetch({
      "GET /admin/users": json(200, { users: [USER], limit: 20, offset: 0 }),
      "POST /admin/users/u1/ban": json(200, { message: "User banned successfully" }),
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const { users } = await client.admin.users.list({ search: "ada" });
    expect(users).toHaveLength(1);
    await client.admin.users.ban({ userId: "u1" });
    for (const req of m.requests) expect(req.headers.get("X-GoAuth-Session")).toBeNull();
    expect(m.calls().map((r) => `${r.method} ${r.path}`)).toEqual(["GET /admin/users", "POST /admin/users/u1/ban"]);
    expect(m.calls()[0]!.search.get("search")).toBe("ada");
  });

  test("daily stats have every day of the range, zero when go-auth has none", async () => {
    const m = mockFetch({
      "GET /admin/stats/registrations": json(200, {
        registrations: [
          { date: "2026-03-02T00:00:00Z", count: 4 },
          { date: "2026-03-04T00:00:00Z", count: 1 },
        ],
      }),
      "GET /admin/stats/logins": json(200, { logins: null }),
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    // A range that starts and ends mid-day covers those whole UTC days.
    const range = { from: "2026-03-01T15:30:00Z", to: "2026-03-04T08:00:00Z" };
    expect((await client.admin.stats.registrations(range)).registrations).toEqual([
      { date: "2026-03-01T00:00:00Z", count: 0 },
      { date: "2026-03-02T00:00:00Z", count: 4 },
      { date: "2026-03-03T00:00:00Z", count: 0 },
      { date: "2026-03-04T00:00:00Z", count: 1 },
    ]);
    expect((await client.admin.stats.logins({ ...range, userId: "u1" })).logins.map((d) => d.count)).toEqual([0, 0, 0, 0]);
    expect(m.calls()[0]!.search.get("from")).toBe(range.from);
  });

  test("a call the role does not allow fails with forbidden", async () => {
    const m = mockFetch({ "GET /admin/stats": apiError(403, "forbidden", "Insufficient permissions") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const err = await client.admin.stats.get().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(GoAuthError);
    expect((err as GoAuthError).code).toBe("forbidden");
  });

  test("role writes send the revision as If-Match and emit changed", async () => {
    const m = mockFetch({
      "PUT /admin/authorization/roles/r1/permissions": json(200, { ...ROLE, revision: 4 }),
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const seen: ChangedEvent[] = [];
    client.events.on("changed", (e) => seen.push(e));
    await client.admin.roles.setPermissions({ role: { id: "r1", revision: 3 }, permissionKeys: ["goauth.app.users.ban"] });
    const put = m.calls()[0]!;
    expect(put.headers.get("If-Match")).toBe('"3"');
    expect(put.body).toEqual({ permissionKeys: ["goauth.app.users.ban"] });
    expect(seen.map((e) => e.endpoint)).toEqual(["admin.roles.setPermissions"]);
  });

  test("users.setRole sends a fixed role or a permission role to its own route", async () => {
    const m = mockFetch({
      "PATCH /admin/users/u1/role": json(200, { message: "Role updated" }),
      "PUT /admin/authorization/users/u1/role": json(200, { role: ROLE, assignmentRevision: 2 }),
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await client.admin.users.setRole({ userId: "u1", role: "admin" });
    const result = await client.admin.users.setRole({ userId: "u1", role: { id: "r1", revision: 3 }, access: { assignmentRevision: 1 } });
    expectTypeOf(result).toEqualTypeOf<AppUserRoleResult>();
    const [patch, put] = m.calls();
    expect(patch!.body).toEqual({ role: "admin" });
    expect(put!.body).toEqual({ roleId: "r1", expectedRoleRevision: 3, expectedAssignmentRevision: 1 });
  });

  test("getAccess adds can()", async () => {
    const m = mockFetch({
      "GET /admin/authorization/users/u1/access": json(200, {
        role: ROLE,
        isFullAccess: false,
        permissionKeys: ["goauth.app.users.read"],
        assignmentRevision: 1,
        revision: 9,
      }),
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const access = await client.admin.users.getAccess({ userId: "u1" });
    expect(access.can("goauth.app.users.read")).toBe(true);
    expect(access.can("goauth.app.users.ban")).toBe(false);
  });

  test("turned-off features reject locally", async () => {
    const m = mockFetch();
    const client = createGoAuthClient({
      baseUrl: "",
      fetch: m.fetch,
      features: { organizations: false, invites: false, appPermissionManagement: false },
    });
    const anyClient = client as unknown as {
      admin: { orgs: { list(): Promise<unknown> }; invites: { list(): Promise<unknown> }; roles: { list(): Promise<unknown> }; users: { getAccess(i: object): Promise<unknown> } };
    };
    for (const call of [
      () => anyClient.admin.orgs.list(),
      () => anyClient.admin.invites.list(),
      () => anyClient.admin.roles.list(),
      () => anyClient.admin.users.getAccess({ userId: "u1" }),
    ]) {
      await expect(call()).rejects.toBeInstanceOf(GoAuthFeatureDisabledError);
    }
    expect(m.requests).toEqual([]);
    expectTypeOf(client.admin).not.toHaveProperty("orgs");
    expectTypeOf(client.admin).not.toHaveProperty("invites");
    expectTypeOf(client.admin).not.toHaveProperty("roles");
    expectTypeOf(client.admin.users).not.toHaveProperty("getAccess");
    expectTypeOf(client.admin).toHaveProperty("users");
  });

  test("permission keys follow the generated config", () => {
    const config = {
      features: {
        registration: true,
        invites: false,
        oauth: false,
        organizations: false,
        emailChange: false,
        appPermissions: true,
        appPermissionManagement: true,
        orgPermissions: false,
        orgPermissionManagement: false,
      },
      authentication: {
        emailPassword: true,
        oauth: false,
        oauthProviders: [],
        publicRegistration: true,
        inviteSignup: false,
        requireEmailVerification: false,
        requireEmail2FA: false,
      },
      appPermissions: [{ key: "reports.read", name: "Read reports", description: "", defaultFor: [] }],
      orgPermissions: [],
    } as const satisfies GoAuthConfig;
    const _client = createGoAuthClient({ baseUrl: "", config });
    type Keys = Parameters<typeof _client.admin.roles.setPermissions>[0]["permissionKeys"][number];
    expectTypeOf<"reports.read">().toExtend<Keys>();
    expectTypeOf<AppLibraryPermissionKey>().toExtend<Keys>();
    expectTypeOf<"nope">().not.toExtend<Keys>();
  });
});
