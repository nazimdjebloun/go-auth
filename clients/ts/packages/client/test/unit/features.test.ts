import { describe, expect, expectTypeOf, test } from "vitest";
import {
  createGoAuthClient,
  GoAuthFeatureDisabledError,
  isFeatureDisabled,
  type AnyGoAuthClient,
  type CurrentUser,
  type FixedRoleUser,
  type GoAuthClient,
  type PermissionRoleUser,
  type User,
  type UserOf,
} from "../../src/index.js";
import { createGoAuthAdminClient } from "../../src/admin.js";
import { json, mockFetch } from "./mock.js";

describe("declared features", () => {
  test("client.features reports the declared flags, true by default", () => {
    expect(Object.values(createGoAuthClient({ baseUrl: "" }).features).every(Boolean)).toBe(true);
    const client = createGoAuthClient({ baseUrl: "", features: { oauth: false } });
    expect(client.features).toMatchObject({ oauth: false, organizations: true });
  });

  test("a feature declared false rejects locally at any depth", async () => {
    const m = mockFetch();
    const client = createGoAuthClient({
      baseUrl: "",
      fetch: m.fetch,
      features: { organizations: false, registration: false, emailChange: false },
    });
    const anyClient = client as unknown as {
      orgs: { list(): Promise<unknown>; members: { list(): Promise<unknown> } };
      signUp: { email(): Promise<unknown> };
      email: { change: { request(): Promise<unknown> } };
    };
    for (const call of [
      () => anyClient.orgs.list(),
      () => anyClient.orgs.members.list(),
      () => anyClient.signUp.email(),
      () => anyClient.email.change.request(),
    ]) {
      const err = await call().catch((e: unknown) => e);
      expect(err).toBeInstanceOf(GoAuthFeatureDisabledError);
      expect(err).toMatchObject({ code: "feature_disabled", status: 0 });
    }
    expect(isFeatureDisabled(await anyClient.orgs.list().catch((e: unknown) => e), "organizations")).toBe(true);
    expect(m.requests).toHaveLength(0);
  });

  test("a disabled namespace is not a thenable", async () => {
    const client = createGoAuthClient({ baseUrl: "", features: { oauth: false } });
    const ns = (client as unknown as { oauth: unknown }).oauth;
    await expect(Promise.resolve(ns)).resolves.toBe(ns);
  });

  test("serializing a client starts no request and leaves no rejected promise", async () => {
    const rejections: unknown[] = [];
    const onRejection = (reason: unknown) => void rejections.push(reason);
    process.on("unhandledRejection", onRejection);
    try {
      const client = createGoAuthClient({ baseUrl: "", features: { oauth: false, organizations: false } });
      // What React's dev tooling and loggers do with a value a server component awaited.
      JSON.stringify(client);
      JSON.stringify({ oauth: (client as unknown as { oauth: unknown }).oauth });
      await new Promise((resolve) => setTimeout(resolve, 10));
      expect(rejections).toEqual([]);
    } finally {
      process.off("unhandledRejection", onRejection);
    }
  });

  test("nested permission features can be off while organizations stay on", async () => {
    const m = mockFetch({ "GET /auth/orgs": json(200, { orgs: [], limit: 20, offset: 0 }) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch, features: { orgPermissions: false, orgPermissionManagement: false } });
    await expect(client.orgs.list()).resolves.toMatchObject({ orgs: [] });
    const anyOrgs = client.orgs as unknown as {
      getAccess(): Promise<unknown>;
      roles: { list(): Promise<unknown> };
      members: { getRole(): Promise<unknown> };
    };
    await expect(anyOrgs.getAccess()).rejects.toMatchObject({ feature: "orgPermissions" });
    await expect(anyOrgs.roles.list()).rejects.toMatchObject({ feature: "orgPermissionManagement" });
    await expect(anyOrgs.members.getRole()).rejects.toMatchObject({ feature: "orgPermissionManagement" });
  });

  test("the admin client honours its own features", async () => {
    const admin = createGoAuthAdminClient({ baseUrl: "", features: { invites: false } });
    const anyAdmin = admin.admin as unknown as { invites: { list(): Promise<unknown> } };
    await expect(anyAdmin.invites.list()).rejects.toMatchObject({ feature: "invites" });
    expect(typeof admin.admin.users.list).toBe("function");
  });
});

// Compile-time checks: `pnpm typecheck` fails if these stop holding.
function typeChecks() {
  const all = createGoAuthClient({ baseUrl: "" });
  expectTypeOf(all).toHaveProperty("orgs");
  expectTypeOf(all).toHaveProperty("signUp");
  expectTypeOf(all.signIn).toHaveProperty("email");
  const state = all.store.getSnapshot();
  if (state.status === "signedIn") {
    // The status narrows the user: no `!` needed, and hasPassword is known.
    expectTypeOf(state.user).toEqualTypeOf<CurrentUser<User>>();
    expectTypeOf(state.user.hasPassword).toEqualTypeOf<boolean>();
  } else {
    expectTypeOf(state.user).toEqualTypeOf<null>();
  }
  if (state.status === "twoFactorRequired") expectTypeOf(state.twoFactor.challengeId).toEqualTypeOf<string>();
  expectTypeOf<UserOf<typeof all>>().toEqualTypeOf<CurrentUser<User>>();

  const minimal = createGoAuthClient({
    baseUrl: "",
    features: { organizations: false, appPermissions: false, registration: false, emailChange: false, invites: false, oauth: false },
  });
  // @ts-expect-error organizations is off
  minimal.orgs;
  // @ts-expect-error appPermissions is off
  minimal.access;
  // @ts-expect-error registration is off
  minimal.signUp;
  // @ts-expect-error emailChange is off
  minimal.email.change;
  // @ts-expect-error invites is off
  minimal.invites;
  // @ts-expect-error oauth is off
  minimal.oauth;
  expectTypeOf<UserOf<typeof minimal>>().toEqualTypeOf<CurrentUser<FixedRoleUser>>();

  const permissions = createGoAuthClient({ baseUrl: "", features: { appPermissions: true, orgPermissionManagement: false } });
  expectTypeOf(permissions.access.get).toBeFunction();
  expectTypeOf(permissions.orgs.getAccess).toBeFunction();
  // @ts-expect-error orgPermissionManagement is off
  permissions.orgs.roles;
  // @ts-expect-error orgPermissionManagement is off
  permissions.orgs.members.getAccess;
  // Without it, members take fixed roles only.
  void permissions.orgs.members.setRole({ member: { orgId: "o", userId: "u" }, role: "admin" });
  // @ts-expect-error a permission role needs orgPermissionManagement
  void permissions.orgs.members.setRole({ member: { orgId: "o", userId: "u" }, role: { orgId: "o", id: "r", revision: 1 } });
  expectTypeOf<UserOf<typeof permissions>>().toEqualTypeOf<CurrentUser<PermissionRoleUser>>();

  const fixed = createGoAuthClient({ baseUrl: "", features: { appPermissions: false } });
  const user = fixed.store.getSnapshot().user;
  if (user) {
    expectTypeOf(user.role).toEqualTypeOf<"admin" | "user">();
    // @ts-expect-error no app permission role with fixed roles
    user.appRoleId;
  }

  // Revisioned writes take the role as last read, which carries its revision.
  // @ts-expect-error missing revision
  void all.orgs.roles.delete({ role: { orgId: "o", id: "r" } });
  void all.orgs.roles.delete({ role: { orgId: "o", id: "r", revision: 1 } });

  const typed: GoAuthClient<{ organizations: false }> = minimal as unknown as GoAuthClient<{ organizations: false }>;
  void typed;
  // Any client fits a provider typed with AnyGoAuthClient.
  const providers: AnyGoAuthClient[] = [all, minimal, permissions, fixed];
  void providers;
}
void typeChecks;
