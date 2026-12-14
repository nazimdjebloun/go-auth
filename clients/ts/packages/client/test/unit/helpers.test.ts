import { describe, expect, test } from "vitest";
import {
  createGoAuthClient,
  errorMessage,
  GoAuthError,
  GoAuthFeatureDisabledError,
  GoAuthNetworkError,
  hasAllPermissions,
  hasAnyPermission,
  canCall,
  endpointOf,
  hasPermission,
  isBuiltInRole,
  isFullAccessRole,
  isFeatureDisabled,
  isGoAuthError,
  isNetworkError,
  isNotInitialized,
  isRateLimited,
  isReauthenticationRequired,
  isRevisionMismatch,
  isSessionLost,
  withPermissionChecks,
} from "../../src/index.js";
import { DISABLED_CODES, FEATURE_HINTS } from "../../src/features.js";
import { GO_CONFIG_NAMES } from "../generated/config.js";
import { SESSION_LOST_CODES } from "../../src/errors.js";
import { ERROR_STATUS } from "../generated/errors.js";
import { apiError, json, ME, mockFetch } from "./mock.js";

const err = (code: string, status = 400) => new GoAuthError({ code, status, message: code });

describe("errorMessage", () => {
  test("words the cases a server message does not cover", () => {
    expect(errorMessage(new GoAuthNetworkError("offline"))).toMatch(/reach the server/);
    expect(errorMessage(new GoAuthError({ code: "rate_limit_exceeded", status: 429, message: "x", retryAfter: 30 }))).toMatch(/30 seconds/);
    expect(errorMessage(err("session_expired", 401))).toMatch(/session ended/);
    expect(errorMessage(err("revision_mismatch", 412))).toMatch(/changed this/);
    expect(errorMessage(new GoAuthFeatureDisabledError({ code: "feature_disabled", status: 0, message: "x", feature: "oauth" }))).toMatch(/turned off/);
  });

  test("uses the server's message, an override, or the error's own text", () => {
    expect(errorMessage(new GoAuthError({ code: "credentials_invalid", status: 401, message: "Invalid email or password" }))).toBe(
      "Invalid email or password",
    );
    expect(errorMessage(err("credentials_invalid", 401), { credentials_invalid: "Wrong password." })).toBe("Wrong password.");
    expect(errorMessage(err("forbidden", 403), { forbidden: (e) => `No (${e.status})` })).toBe("No (403)");
    expect(errorMessage(new GoAuthNetworkError("x"), { network: "Offline" })).toBe("Offline");
    expect(errorMessage(new Error("boom"))).toBe("boom");
    expect(errorMessage("plain")).toBe("plain");
    expect(errorMessage(42)).toBe("Something went wrong.");
  });
});

describe("error helpers", () => {
  test("classify codes", () => {
    expect(isSessionLost(err("session_expired", 401))).toBe(true);
    expect(isSessionLost(err("user_banned", 403))).toBe(true);
    expect(isSessionLost(err("credentials_invalid", 401))).toBe(false);
    expect(isReauthenticationRequired(err("two_factor_required", 403))).toBe(true);
    expect(isRateLimited(err("rate_limit_exceeded", 429))).toBe(true);
    expect(isRateLimited(err("rate_limit_unavailable", 503))).toBe(true);
    expect(isRevisionMismatch(err("revision_mismatch", 412))).toBe(true);
    expect(isNotInitialized(err("org_permissions_not_initialized", 503))).toBe(true);
    expect(isGoAuthError(new Error("x"))).toBe(false);
    expect(isNetworkError(new GoAuthNetworkError("x"))).toBe(true);
    const disabled = new GoAuthFeatureDisabledError({ code: "oauth_disabled", status: 503, message: "", feature: "oauth" });
    expect(isFeatureDisabled(disabled)).toBe(true);
    expect(isFeatureDisabled(disabled, "organizations")).toBe(false);
    expect(isFeatureDisabled(err("oauth_disabled"))).toBe(false);
    expect(disabled).toBeInstanceOf(GoAuthError);
    expect(disabled.name).toBe("GoAuthFeatureDisabledError");
  });

  test("guards work across duplicate copies of the package (brand, not instanceof)", () => {
    const foreign = Object.assign(new Error("x"), { code: "unauthorized", status: 401 });
    Object.defineProperty(foreign, Symbol.for("@go-auth/client.error"), { value: true });
    expect(isGoAuthError(foreign, "unauthorized")).toBe(true);
  });
});

describe("generated contract", () => {
  test("every *_disabled code the server knows maps to a feature", () => {
    const disabled = Object.keys(ERROR_STATUS).filter((code) => code.endsWith("_disabled"));
    expect(disabled.length).toBeGreaterThan(0);
    for (const code of disabled) expect(DISABLED_CODES, code).toHaveProperty(code);
    for (const code of Object.keys(DISABLED_CODES)) expect(ERROR_STATUS[code], code).toBe(503);
  });

  test("session-lost codes exist and are 401/403", () => {
    for (const code of SESSION_LOST_CODES) {
      expect([401, 403], code).toContain(ERROR_STATUS[code]);
    }
  });

  test("every 401 code is classified: session lost, or a failed credential check", () => {
    // A new 401 code must be added to SESSION_LOST_CODES or to this list.
    const NOT_SESSION_LOST = new Set(["credentials_invalid"]);
    const unclassified = Object.entries(ERROR_STATUS)
      .filter(([code, status]) => status === 401 && !SESSION_LOST_CODES.has(code) && !NOT_SESSION_LOST.has(code))
      .map(([code]) => code);
    expect(unclassified).toEqual([]);
  });

  test("disabled-feature messages name go-auth config that exists", () => {
    for (const [feature, hint] of Object.entries(FEATURE_HINTS)) {
      const inParens = /\(([^)]+)\)/.exec(hint)?.[1] ?? "";
      const names = inParens.match(/\b[A-Z]\w*(?:\.[A-Z]\w*)?\b/g) ?? [];
      expect(names.length, feature).toBeGreaterThan(0);
      for (const name of names) expect(GO_CONFIG_NAMES.has(name), `${feature}: ${name}`).toBe(true);
    }
  });

  test("codes the SDK relies on exist", () => {
    for (const code of [
      "csrf_token_required",
      "csrf_token_invalid",
      "csrf_token_mismatch",
      "route_not_found",
      "method_not_allowed",
      "revision_mismatch",
      "two_factor_required",
      "rate_limit_exceeded",
      "rate_limit_unavailable",
      "app_permissions_not_initialized",
      "org_permissions_not_initialized",
    ]) {
      expect(ERROR_STATUS, code).toHaveProperty(code);
    }
  });
});

describe("permission checks", () => {
  const access = { role: {}, isFullAccess: false, permissionKeys: ["projects.read", "projects.update"], assignmentRevision: 1, revision: 1 };

  test("helpers", () => {
    expect(hasPermission(access, "projects.read")).toBe(true);
    expect(hasPermission(access, "projects.delete")).toBe(false);
    expect(hasAllPermissions(access, ["projects.read", "projects.update"])).toBe(true);
    expect(hasAllPermissions(access, ["projects.read", "projects.delete"])).toBe(false);
    expect(hasAnyPermission(access, ["projects.delete", "projects.read"])).toBe(true);
    expect(hasPermission({ isFullAccess: true, permissionKeys: [] }, "anything")).toBe(true);
  });

  test("snapshots keep the server JSON and add non-enumerable checks", () => {
    const snap = withPermissionChecks(access);
    expect(snap.can("projects.read")).toBe(true);
    expect(snap.canAny(["x", "projects.update"])).toBe(true);
    expect(snap.canAll(["x"])).toBe(false);
    expect(JSON.parse(JSON.stringify(snap))).toEqual(access);
    expect(Object.keys(snap)).not.toContain("can");
  });

  test("null permission keys from Go are treated as none", () => {
    const snap = withPermissionChecks({ isFullAccess: false, permissionKeys: null as unknown as string[] });
    expect(snap.can("a")).toBe(false);
  });

  test("canCall checks the permission go-auth's route requires", () => {
    const client = createGoAuthClient({ baseUrl: "" });
    const appAccess = { role: { id: "r1" }, isFullAccess: false, permissionKeys: ["goauth.app.users.ban"] };
    // The key comes from go-auth's route table.
    expect(endpointOf(client.admin.users.ban)?.permission).toEqual({ scope: "app", key: "goauth.app.users.ban" });
    expect(canCall(appAccess, client.admin.users.ban)).toBe(true);
    expect(canCall(appAccess, client.admin.users.delete)).toBe(false);
    // Admin-only routes need full access.
    expect(endpointOf(client.admin.orgs.list)?.permission).toEqual({ scope: "app", key: null });
    expect(canCall(appAccess, client.admin.orgs.list)).toBe(false);
    expect(canCall({ ...appAccess, isFullAccess: true }, client.admin.orgs.list)).toBe(true);
    // A route without a permission check is allowed.
    expect(endpointOf(client.orgs.list)?.permission).toBeUndefined();
    expect(canCall(appAccess, client.orgs.list)).toBe(true);
    // Org routes take the org's access, and snapshots carry canCall too.
    const orgAccess = withPermissionChecks({ role: { orgId: "o1" }, isFullAccess: false, permissionKeys: ["goauth.org.organization.update"] });
    expect(orgAccess.canCall(client.orgs.update)).toBe(true);
    expect(orgAccess.canCall(client.orgs.delete)).toBe(false);
    // A route any member may call: holding the org's access is enough.
    expect(endpointOf(client.orgs.members.list)?.permission).toEqual({ scope: "org", key: null });
    expect(orgAccess.canCall(client.orgs.members.list)).toBe(true);
    expect(() => canCall(appAccess, client.orgs.update)).toThrow(/org's access/);
    expect(() => orgAccess.canCall(client.admin.users.ban)).toThrow(/app access/);
    expect(() => canCall(appAccess, client.admin.users)).toThrow(TypeError);
  });

  test("role helpers follow go-auth's protection rules", () => {
    // Built-in roles cannot be renamed, disabled or deleted.
    for (const systemKey of ["platform_admin", "user", "owner", "admin", "member"]) expect(isBuiltInRole({ systemKey })).toBe(true);
    expect(isBuiltInRole({})).toBe(false);
    // Only the full-access roles have fixed grants.
    expect(isFullAccessRole({ systemKey: "platform_admin" })).toBe(true);
    expect(isFullAccessRole({ systemKey: "owner" })).toBe(true);
    for (const systemKey of ["user", "admin", "member"]) expect(isFullAccessRole({ systemKey })).toBe(false);
    expect(isFullAccessRole({})).toBe(false);
  });

  test("access.get never turns a disabled feature into an answer", async () => {
    const m = mockFetch({ "GET /auth/access": apiError(404, "route_not_found") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await expect(client.access.get()).rejects.toBeInstanceOf(GoAuthFeatureDisabledError);
  });
});

describe("oauth", () => {
  const client = createGoAuthClient({ baseUrl: "" });

  test("parseCallback reads every outcome", () => {
    expect(client.oauth.parseCallback("https://app.test/auth/callback?step=authenticated")).toEqual({ step: "authenticated" });
    expect(client.oauth.parseCallback("/auth/callback?step=linked")).toEqual({ step: "linked" });
    expect(
      client.oauth.parseCallback("/auth/callback?step=two_factor&provider=google&challengeId=c1&expiresAt=2026-01-01T00%3A00%3A00Z"),
    ).toEqual({ step: "two_factor", provider: "google", challengeId: "c1", expiresAt: "2026-01-01T00:00:00Z" });
    expect(client.oauth.parseCallback("/auth/callback?step=verify_email&provider=github&verificationDelivery=sent")).toEqual({
      step: "verify_email",
      provider: "github",
      verificationDelivery: "sent",
    });
    expect(client.oauth.parseCallback("/auth/callback?step=verify_invite_email&challengeId=i1")).toEqual({
      step: "verify_invite_email",
      challengeId: "i1",
    });
    expect(client.oauth.parseCallback("/auth/callback?error=access_denied&provider=google")).toEqual({
      step: "error",
      error: "access_denied",
      provider: "google",
    });
    expect(client.oauth.parseCallback("/auth/callback")).toMatchObject({ step: "error", error: "invalid_request" });
  });

  test("handleCallback updates the store", async () => {
    const m = mockFetch({ "GET /auth/me": json(200, ME) });
    const c = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await c.oauth.handleCallback("/auth/callback?step=authenticated");
    expect(c.store.getSnapshot().status).toBe("signedIn");

    const c2 = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await c2.oauth.handleCallback("/auth/callback?step=two_factor&provider=google&challengeId=c9");
    expect(c2.store.getSnapshot()).toMatchObject({ status: "twoFactorRequired", twoFactor: { challengeId: "c9", provider: "google" } });

    await expect(c2.oauth.handleCallback("/auth/callback?error=provider_error")).rejects.toMatchObject({
      code: "provider_error",
      status: 0,
    });
  });

  test("authorizationUrl returns the provider URL from JSON", async () => {
    const m = mockFetch({ "GET /auth/oauth/google": json(200, { url: "https://accounts.example/authorize?state=x" }) });
    const c = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await expect(c.oauth.authorizationUrl({ provider: "google" })).resolves.toBe("https://accounts.example/authorize?state=x");
  });

  test("start needs a browser", async () => {
    const m = mockFetch({ "GET /auth/oauth/google": json(200, { url: "https://accounts.example/authorize" }) });
    const c = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await expect(c.oauth.start({ provider: "google" })).rejects.toThrow(/needs a browser/);
  });
});
