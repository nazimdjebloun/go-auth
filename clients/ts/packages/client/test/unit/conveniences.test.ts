import { afterEach, describe, expect, expectTypeOf, test, vi } from "vitest";
import { createGoAuthClient, isGoAuthError, orgSlug, safeRedirect, signOutMessage, validatePassword, type GoAuthConfig } from "../../src/index.js";
import { createGoAuthAdminClient } from "../../src/admin.js";
import { apiError, json, ME, mockFetch } from "./mock.js";

const POLICY = { minLength: 8, maxLength: 12, requireLetter: true, requireUppercase: false, requireDigit: true, requireSpecial: false };

const FEATURES = {
  registration: true, invites: true, oauth: false, organizations: true, emailChange: true,
  appPermissions: false, appPermissionManagement: false, orgPermissions: false, orgPermissionManagement: false,
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("validatePassword", () => {
  test("gives the server's message, or null", () => {
    expect(validatePassword("abc1", POLICY)).toBe("Password must be at least 8 characters");
    expect(validatePassword("abcdefgh12345", POLICY)).toBe("Password must be no more than 12 characters");
    expect(validatePassword("abcdefgh", POLICY)).toBe("Password must be at least 8 characters with a digit");
    expect(validatePassword("12345678", POLICY)).toBe("Password must be at least 8 characters with a letter");
    expect(validatePassword("abcdefg1", POLICY)).toBeNull();
  });

  test("lists every missing class in the server's order", () => {
    const strict = { ...POLICY, requireUppercase: true, requireSpecial: true };
    expect(validatePassword("        ", strict)).toBe(
      "Password must be at least 8 characters with an uppercase letter, a letter, a digit, a special character",
    );
    expect(validatePassword("Éclair1!", strict)).toBeNull();
  });

  test("counts code points, not UTF-16 units", () => {
    // Four emoji are eight UTF-16 units but four characters.
    expect(validatePassword("😀😀😀😀", { ...POLICY, requireLetter: false, requireDigit: false })).toBe(
      "Password must be at least 8 characters",
    );
  });

  test("says nothing without a policy", () => {
    expect(validatePassword("x", undefined)).toBeNull();
    expect(validatePassword("x", null)).toBeNull();
  });

  test("the client checks against its generated config", () => {
    const config = {
      features: FEATURES,
      authentication: {
        emailPassword: true, oauth: false, oauthProviders: [], publicRegistration: true, inviteSignup: false,
        requireEmailVerification: false, requireEmail2FA: false, passwordPolicy: POLICY,
      },
      appPermissions: [],
      orgPermissions: [],
    } as const satisfies GoAuthConfig;
    const client = createGoAuthClient({ baseUrl: "", config });
    expect(client.config).toBe(config);
    expect(client.validatePassword("short")).toBe("Password must be at least 8 characters");
    expect(createGoAuthClient({ baseUrl: "" }).validatePassword("short")).toBeNull();
  });
});

describe("safeRedirect", () => {
  test("keeps same-site paths", () => {
    expect(safeRedirect("/teams?tab=1#top")).toBe("/teams?tab=1#top");
  });

  test("rejects anything that could leave the site", () => {
    for (const target of ["//evil.example", "/\\evil.example", "https://evil.example/x", "javascript:alert(1)", "/\tx", "teams"]) {
      expect(safeRedirect(target, "/home")).toBe("/home");
    }
    expect(safeRedirect(null)).toBe("/");
    expect(safeRedirect("")).toBe("/");
  });

  test("turns a same-origin URL into a path", () => {
    vi.stubGlobal("location", { origin: "https://app.example" });
    expect(safeRedirect("https://app.example/a?b=1#c")).toBe("/a?b=1#c");
    expect(safeRedirect("https://app.example.evil/a")).toBe("/");
  });
});

describe("signOutMessage", () => {
  test("explains the reasons the user did not choose", () => {
    expect(signOutMessage("logout")).toBeNull();
    expect(signOutMessage("revoked")).toBeNull();
    expect(signOutMessage("banned")).toBe("This account is banned.");
    expect(signOutMessage("remote")).toBe("You signed out in another tab.");
  });

  test("takes overrides, and null to silence one", () => {
    expect(signOutMessage("expired", { expired: "Timed out." })).toBe("Timed out.");
    expect(signOutMessage("remote", { remote: null })).toBeNull();
    expect(signOutMessage("banned", { expired: "x" })).toBe("This account is banned.");
  });
});

describe("orgSlug", () => {
  test("follows go-auth's slug rule", () => {
    expect(orgSlug("Acme Inc.")).toBe("acme-inc");
    expect(orgSlug("  Équipe   Ünü  ")).toBe("equipe-unu");
    expect(orgSlug("!!!")).toBe("");
    const long = orgSlug("a".repeat(62) + " b");
    expect(long).toBe("a".repeat(62));
    expect(long).toMatch(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/);
  });
});

describe("orgs.create", () => {
  const ORG = { id: "o1", name: "Acme Inc.", slug: "acme-inc", createdAt: "", updatedAt: "" };

  test("derives the slug from the name", async () => {
    const m = mockFetch({ "POST /auth/orgs": json(201, ORG) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await client.orgs.create({ name: "Acme Inc." });
    expect(m.calls()[0]?.body).toEqual({ name: "Acme Inc.", slug: "acme-inc" });
  });

  test.each(["org_slug_exists", "org_slug_reserved"])(
    "retries once with a suffix when the slug is taken (%s), and reports no error for it",
    async (code) => {
      const m = mockFetch({ "POST /auth/orgs": [apiError(409, code), json(201, ORG)] });
      const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
      const errors: string[] = [];
      client.events.on("requestError", ({ error }) => errors.push(isGoAuthError(error) ? error.code : error.name));
      await client.orgs.create({ name: "Acme Inc." });
      const second = m.calls()[1]?.body as { slug: string };
      expect(second.slug).toMatch(/^acme-inc-[a-z0-9]{4}$/);
      expect(errors).toEqual([]);
    },
  );

  test("a second conflict, after the retry, is reported", async () => {
    const m = mockFetch({ "POST /auth/orgs": apiError(409, "org_slug_exists") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const errors: string[] = [];
    client.events.on("requestError", ({ error }) => errors.push(isGoAuthError(error) ? error.code : error.name));
    await expect(client.orgs.create({ name: "Acme Inc." })).rejects.toMatchObject({ code: "org_slug_exists" });
    expect(m.calls()).toHaveLength(2);
    expect(errors).toEqual(["org_slug_exists"]);
  });

  test("the first attempt's other errors are still reported", async () => {
    const m = mockFetch({ "POST /auth/orgs": apiError(403, "org_forbidden") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const errors: string[] = [];
    client.events.on("requestError", ({ error }) => errors.push(isGoAuthError(error) ? error.code : error.name));
    await expect(client.orgs.create({ name: "Acme Inc." })).rejects.toMatchObject({ code: "org_forbidden" });
    expect(errors).toEqual(["org_forbidden"]);
  });

  test("an explicit slug is sent as given, and its conflict is the caller's", async () => {
    const m = mockFetch({ "POST /auth/orgs": apiError(409, "org_slug_exists") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const errors: string[] = [];
    client.events.on("requestError", ({ error }) => errors.push(isGoAuthError(error) ? error.code : error.name));
    await expect(client.orgs.create({ name: "Acme", slug: "acme" })).rejects.toMatchObject({ code: "org_slug_exists" });
    expect(m.calls()).toHaveLength(1);
    expect(errors).toEqual(["org_slug_exists"]);
  });

  test("an empty slug (a blank form field) is made from the name", async () => {
    const m = mockFetch({ "POST /auth/orgs": json(201, ORG) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await client.orgs.create({ name: "Acme Inc.", slug: "  " });
    expect(m.calls()[0]?.body).toEqual({ name: "Acme Inc.", slug: "acme-inc" });
  });

  test("a name with nothing usable still gets a slug", async () => {
    const m = mockFetch({ "POST /auth/orgs": json(201, ORG) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await client.orgs.create({ name: "!!!" });
    expect(m.calls()[0]?.body).toMatchObject({ slug: "org" });
  });
});

describe("password.confirmSet", () => {
  test("defaults userId to the signed-in user", async () => {
    const m = mockFetch({ "GET /auth/me": json(200, ME), "POST /auth/set-password/confirm": json(200, { message: "ok" }) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await client.store.init();
    await client.password.confirmSet({ code: "123456", newPassword: "abcdefg1" });
    expect(m.calls()[1]?.body).toEqual({ userId: "u1", code: "123456", newPassword: "abcdefg1" });
  });

  test("needs a userId without a session", async () => {
    const m = mockFetch();
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await expect(client.password.confirmSet({ code: "1", newPassword: "x" })).rejects.toThrow(TypeError);
    expect(m.requests).toHaveLength(0);
  });
});

describe("oauth returnTo", () => {
  function browser() {
    const storage = new Map<string, string>();
    const assign = vi.fn();
    vi.stubGlobal("location", { origin: "https://app.example", href: "https://app.example/", assign });
    vi.stubGlobal("sessionStorage", {
      getItem: (k: string) => storage.get(k) ?? null,
      setItem: (k: string, v: string) => void storage.set(k, v),
      removeItem: (k: string) => void storage.delete(k),
    });
    return { storage, assign };
  }

  test("comes back from the callback, once", async () => {
    const { assign } = browser();
    const m = mockFetch({ "GET /auth/oauth/google": json(200, { url: "https://accounts.example/authorize" }), "GET /auth/me": json(200, ME) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await client.oauth.start({ provider: "google", returnTo: "/teams" });
    expect(assign).toHaveBeenCalledWith("https://accounts.example/authorize");
    expect(m.calls()[0]?.search.has("returnTo")).toBe(false); // stays in this tab
    await expect(client.oauth.handleCallback("/auth/callback?step=authenticated")).resolves.toMatchObject({ returnTo: "/teams" });
    await expect(client.oauth.handleCallback("/auth/callback?step=authenticated")).resolves.toMatchObject({ returnTo: null });
  });

  test("an unsafe returnTo is dropped, and a flow without one forgets the last", async () => {
    const { storage } = browser();
    const m = mockFetch({ "GET /auth/oauth/google": json(200, { url: "https://accounts.example/authorize" }), "GET /auth/me": json(200, ME) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await client.oauth.start({ provider: "google", returnTo: "//evil.example" });
    await expect(client.oauth.handleCallback("/auth/callback?step=authenticated")).resolves.toMatchObject({ returnTo: null });
    await client.oauth.start({ provider: "google", returnTo: "/a" });
    await client.oauth.start({ provider: "google" });
    expect(storage.size).toBe(0);
  });
});

describe("admin client config", () => {
  test("takes its features from the generated config", async () => {
    const m = mockFetch();
    const admin = createGoAuthAdminClient({
      baseUrl: "",
      fetch: m.fetch,
      config: {
        features: { ...FEATURES, organizations: false },
        authentication: {
          emailPassword: true, oauth: false, oauthProviders: [], publicRegistration: false, inviteSignup: false,
          requireEmailVerification: false, requireEmail2FA: false,
        },
        appPermissions: [],
        orgPermissions: [],
      },
    });
    expectTypeOf(admin.admin).not.toHaveProperty("orgs");
    const untyped = admin.admin as unknown as { orgs: { list(params?: object): Promise<unknown> } };
    await expect(untyped.orgs.list()).rejects.toMatchObject({ name: "GoAuthFeatureDisabledError" });
    expect(m.requests).toHaveLength(0);
  });
});

describe("provider names", () => {
  test("a generated config types oauth.start's provider", () => {
    const config = {
      features: { ...FEATURES, oauth: true },
      authentication: {
        emailPassword: true, oauth: true, oauthProviders: ["github"], publicRegistration: true, inviteSignup: false,
        requireEmailVerification: false, requireEmail2FA: false,
      },
      appPermissions: [],
      orgPermissions: [],
    } as const satisfies GoAuthConfig;
    const client = createGoAuthClient({ baseUrl: "", config });
    expectTypeOf(client.oauth.authorizationUrl).parameter(0).toEqualTypeOf<{ provider: "github" }>();
    // @ts-expect-error -- not a registered provider
    void (() => client.oauth.authorizationUrl({ provider: "gitlab" }));
    // Without a config, any name.
    expectTypeOf(createGoAuthClient({ baseUrl: "" }).oauth.authorizationUrl).parameter(0).toEqualTypeOf<{ provider: string }>();
  });
});
