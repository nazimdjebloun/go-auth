import { describe, expect, expectTypeOf, test } from "vitest";
import {
  createGoAuthClient,
  GoAuthFeatureDisabledError,
  type CurrentUser,
  type FixedRoleUser,
  type GoAuthConfig,
  type OrgLibraryPermissionKey,
  type OrgAccessOf,
  type SignOutReason,
  type User,
  type UserOf,
} from "../../src/index.js";
import { json, ME, mockFetch, USER } from "./mock.js";

/** What `go-auth generate` writes for a backend with orgs and two org permissions. */
const goAuthConfig = {
  features: {
    registration: true,
    invites: false,
    oauth: false,
    organizations: true,
    emailChange: false,
    appPermissions: false,
    appPermissionManagement: false,
    orgPermissions: true,
    orgPermissionManagement: true,
  },
  authentication: {
    emailPassword: true,
    oauth: false,
    oauthProviders: [],
    publicRegistration: true,
    inviteSignup: false,
    requireEmailVerification: true,
    requireEmail2FA: false,
  },
  appPermissions: [],
  orgPermissions: [
    { key: "projects.read", name: "Read projects", description: "", defaultFor: ["org:admin", "org:member"] },
    { key: "projects.manage", name: "Manage projects", description: "", defaultFor: ["org:admin"] },
  ],
} as const satisfies GoAuthConfig;

describe("config", () => {
  test("the generated config sets the client's features", async () => {
    const m = mockFetch();
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch, config: goAuthConfig });
    expect(client.features).toMatchObject({ oauth: false, invites: false, emailChange: false, organizations: true, registration: true });
    const anyClient = client as unknown as { oauth: { connected(): Promise<unknown> } };
    await expect(anyClient.oauth.connected()).rejects.toBeInstanceOf(GoAuthFeatureDisabledError);
    expect(m.requests).toHaveLength(0);
  });
});

describe("on: listeners from the config", () => {
  test("fire when a session is loaded and when it ends", async () => {
    const signedIn: string[] = [];
    const signedOut: SignOutReason[] = [];
    const m = mockFetch({ "GET /auth/me": json(200, ME), "POST /auth/logout": json(200, { step: "sign_in", message: "Logged out" }) });
    const client = createGoAuthClient({
      baseUrl: "",
      fetch: m.fetch,
      on: {
        signedIn: ({ user }) => signedIn.push(user.email),
        signedOut: ({ reason }) => signedOut.push(reason),
      },
    });
    await client.store.init();
    expect(signedIn).toEqual([USER.email]);
    await client.signOut();
    expect(signedOut).toEqual(["logout"]);
  });
});

// Compile-time checks: `pnpm typecheck` fails if these stop holding.
function typeChecks() {
  const client = createGoAuthClient({ baseUrl: "", config: goAuthConfig });
  // Features come from the config.
  // @ts-expect-error oauth is off in the backend config
  client.oauth;
  // @ts-expect-error appPermissions is off in the backend config
  client.access;
  expectTypeOf(client).toHaveProperty("signUp");
  expectTypeOf<UserOf<typeof client>>().toEqualTypeOf<CurrentUser<FixedRoleUser>>();

  // Permission checks accept the declared keys and go-auth's built-ins only.
  type OrgKey = "projects.read" | "projects.manage" | OrgLibraryPermissionKey;
  void client.orgs.getAccess({ orgId: "o" }).then((access) => {
    expectTypeOf(access.can).parameter(0).toEqualTypeOf<OrgKey>();
    access.can("projects.manage");
    access.can("goauth.org.invites.create");
    // @ts-expect-error not a declared key
    access.can("projects.mange");
  });

  // Roles and definitions carry the same key types, and systemKey names the built-in roles.
  void client.orgs.roles.list({ orgId: "o" }).then(({ roles }) => {
    expectTypeOf(roles[0]!.permissionKeys).toEqualTypeOf<OrgKey[]>();
    expectTypeOf(roles[0]!.systemKey).toEqualTypeOf<"owner" | "admin" | "member" | undefined>();
    // Granting a role's keys back needs no cast.
    void client.orgs.roles.setPermissions({ role: roles[0]!, permissionKeys: roles[0]!.permissionKeys });
  });
  void client.orgs.permissions.list({ orgId: "o" }).then(({ permissions }) => {
    const p = permissions[0]!;
    // An undeclared definition keeps a plain string key.
    if (p.isDeclared) expectTypeOf(p.key).toEqualTypeOf<OrgKey>();
    else expectTypeOf(p.key).toEqualTypeOf<string>();
  });
  void client.orgs.permissions.library({ orgId: "o" }).then(({ permissions }) => {
    expectTypeOf(permissions[0]!.key).toEqualTypeOf<OrgLibraryPermissionKey>();
  });
  void client.orgs.getAccess({ orgId: "o" }).then((access) => {
    expectTypeOf(access.role.systemKey).toEqualTypeOf<"owner" | "admin" | "member" | undefined>();
    expectTypeOf(access.permissionKeys).toEqualTypeOf<OrgKey[]>();
  });

  // The access types are nameable from the client alone.
  expectTypeOf<Parameters<OrgAccessOf<typeof client>["can"]>[0]>().toEqualTypeOf<OrgKey>();

  // Without a config, keys are plain strings.
  const plain = createGoAuthClient({ baseUrl: "" });
  void plain.orgs.getAccess({ orgId: "o" }).then((access) => expectTypeOf(access.can).parameter(0).toEqualTypeOf<string>());

  // Plain-English state: the flags narrow like `status`.
  const state = plain.store.getSnapshot();
  if (state.isAuthenticated) expectTypeOf(state.user).toEqualTypeOf<CurrentUser<User>>();
  else expectTypeOf(state.user).toEqualTypeOf<null>();
}
void typeChecks;
