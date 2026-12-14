/**
 * The SDK against go-auth with the optional features off
 * (tools/testserver, GOAUTH_MODE=minimal). Nothing is declared to the SDK, so
 * every disabled feature has to be recognised from the server's answer.
 */
import { beforeAll, describe, expect, test } from "vitest";
import { GoAuthFeatureDisabledError, isFeatureDisabled, type Feature } from "../../src/index.js";
import { adminSignIn, app, email, MINIMAL_URL, PASSWORD, serverUp } from "./harness.js";

beforeAll(async () => {
  if (!(await serverUp(MINIMAL_URL))) throw new Error(`go-auth testserver (minimal) is not running at ${MINIMAL_URL}; run \`pnpm testserver\``);
});

async function expectDisabled(call: () => Promise<unknown>, feature: Feature) {
  const err = await call().then(
    () => {
      throw new Error(`expected ${feature} to be disabled`);
    },
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(GoAuthFeatureDisabledError);
  expect(isFeatureDisabled(err, feature)).toBe(true);
  expect((err as GoAuthFeatureDisabledError).status).toBeGreaterThan(0);
  expect((err as GoAuthFeatureDisabledError).message).toMatch(/turned off/);
}

describe("core features still work", () => {
  test("register signs in directly and the user has a fixed role", async () => {
    const c = app(MINIMAL_URL);
    const res = await c.signUp.email({ email: email("min"), password: PASSWORD, name: "Min" });
    expect(res.step).toBe("authenticated");
    const user = c.store.getSnapshot().user!;
    expect(user.role).toBe("user");
    expect(user.appRoleId).toBeUndefined();
    expect((await c.sessions.list()).sessions).toHaveLength(1);
  });
});

describe("disabled features reject with GoAuthFeatureDisabledError", () => {
  test("signed in", async () => {
    const c = app(MINIMAL_URL);
    await c.signUp.email({ email: email("off"), password: PASSWORD, name: "Off" });

    await expectDisabled(() => c.orgs.list(), "organizations");
    await expectDisabled(() => c.orgs.create({ name: "x", slug: "x" }), "organizations");
    await expectDisabled(() => c.access.get(), "appPermissions");
    await expectDisabled(() => c.email.change.request({ newEmail: email(), password: PASSWORD }), "emailChange");
    await expectDisabled(() => c.oauth.connected(), "oauth");
    await expectDisabled(() => c.oauth.authorizationUrl({ provider: "google" }), "oauth");
    // A disabled feature is not a lost session.
    expect(c.store.getSnapshot().status).toBe("signedIn");
  });

  test("anonymous", async () => {
    const c = app(MINIMAL_URL);
    await expectDisabled(() => c.invites.lookup({ code: "x" }), "invites");
    await expectDisabled(() => c.orgs.invites.accept({ code: "x" }), "organizations");
  });

  test("admin", async () => {
    const a = await adminSignIn(MINIMAL_URL);
    expect(Array.isArray((await a.admin.users.list()).users)).toBe(true);
    await expectDisabled(() => a.admin.orgs.list(), "organizations");
    await expectDisabled(() => a.admin.invites.list(), "invites");
    await expectDisabled(() => a.admin.roles.list(), "appPermissionManagement");
  });
});

describe("declared features", () => {
  test("declaring a feature off rejects locally without calling the server", async () => {
    const c = app(MINIMAL_URL, { organizations: false });
    const orgs = (c as unknown as { orgs: { list(): Promise<unknown> } }).orgs;
    const err = await orgs.list().catch((e: unknown) => e);
    expect(err).toMatchObject({ code: "feature_disabled", status: 0, feature: "organizations" });
    expect(c.browser.cookies.size).toBe(0); // not even a CSRF bootstrap
  });
});
