/**
 * Regression tests for the code-quality review (PLANS/ts-client-review.md):
 * each block names the finding it pins.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { authStateOf, createGoAuthClient, endpointOf, GoAuthError, isGoAuthError, type SignOutReason } from "../../src/index.js";
import { apiError, deferred, json, ME, mockFetch, SESSION, USER } from "./mock.js";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function setup(routes: Parameters<typeof mockFetch>[0]) {
  const m = mockFetch(routes);
  const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
  const signedOut: SignOutReason[] = [];
  client.events.on("signedOut", ({ reason }) => signedOut.push(reason));
  return { m, client, signedOut };
}

const TWO_FACTOR = { step: "two_factor", challengeId: "c1", expiresAt: "2026-01-01T00:10:00Z", codeSent: true };

describe("1.1 a reload keeps steps that have no session", () => {
  test("init after a two_factor login keeps the challenge", async () => {
    const { client, signedOut } = setup({
      "POST /auth/login": json(200, TWO_FACTOR),
      "GET /auth/me": apiError(401, "unauthorized"),
    });
    await client.signIn.email({ email: "e", password: "p" });
    await client.store.init();
    await client.store.reload();
    expect(client.store.getSnapshot()).toMatchObject({ status: "twoFactorRequired", twoFactor: { challengeId: "c1" } });
    expect(signedOut).toEqual([]);
  });

  test("an OAuth callback challenge survives a layout's init()", async () => {
    const { client } = setup({ "GET /auth/me": apiError(401, "unauthorized") });
    await client.oauth.handleCallback("/auth/callback?step=two_factor&challengeId=c9&provider=dev");
    await client.store.init();
    expect(client.store.getSnapshot()).toMatchObject({ status: "twoFactorRequired", twoFactor: { challengeId: "c9", provider: "dev" } });
  });

  test("a verify_email step after sign-up survives a reload, silently", async () => {
    const { client, signedOut } = setup({
      "POST /auth/register": json(200, { step: "verify_email", user: { ...USER, isVerified: false } }),
      "GET /auth/me": apiError(401, "unauthorized"),
    });
    await client.signUp.email({ email: "ada@example.com", password: "p", name: "Ada" });
    await client.store.reload();
    expect(client.store.getSnapshot()).toMatchObject({ status: "verificationRequired", verification: { email: "ada@example.com", hasSession: false } });
    expect(signedOut).toEqual([]);
  });

  test("an unverified session that ends does sign out", async () => {
    const { client, signedOut } = setup({
      "GET /auth/me": [json(200, { step: "verify_email", id: "u1", email: "e", isVerified: false }), apiError(401, "session_expired")],
    });
    await client.store.init();
    expect(client.store.getSnapshot()).toMatchObject({ status: "verificationRequired", verification: { hasSession: true } });
    await client.store.reload();
    expect(client.store.getSnapshot().status).toBe("signedOut");
    expect(signedOut).toEqual(["expired"]);
  });
});

describe("1.3 listener errors stay contained", () => {
  test("a throwing event listener is reported, and the call still resolves", async () => {
    const report = vi.fn();
    vi.stubGlobal("reportError", report);
    const { client } = setup({ "POST /auth/login": json(200, { step: "authenticated", user: USER, session: SESSION }) });
    const after = vi.fn();
    client.events.on("signedIn", () => {
      throw new Error("listener bug");
    });
    client.events.on("signedIn", after);
    await expect(client.signIn.email({ email: "e", password: "p" })).resolves.toMatchObject({ step: "authenticated" });
    expect(report).toHaveBeenCalledWith(expect.objectContaining({ message: "listener bug" }));
    expect(after).toHaveBeenCalled();
  });

  test("without reportError (Node) it logs instead of crashing", async () => {
    vi.stubGlobal("reportError", undefined);
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    const { client } = setup({ "POST /auth/login": json(200, { step: "authenticated", user: USER, session: SESSION }) });
    client.events.on("signedIn", () => {
      throw new Error("listener bug");
    });
    await client.signIn.email({ email: "e", password: "p" });
    expect(log).toHaveBeenCalledWith(expect.objectContaining({ message: "listener bug" }));
  });

  test("a throwing store subscriber does not reject login or starve other subscribers", async () => {
    vi.stubGlobal("reportError", vi.fn());
    const { client } = setup({ "POST /auth/login": json(200, { step: "authenticated", user: USER, session: SESSION }) });
    const other = vi.fn();
    client.store.subscribe(() => {
      throw new Error("render bug");
    });
    client.store.subscribe(other);
    await expect(client.signIn.email({ email: "e", password: "p" })).resolves.toBeDefined();
    expect(client.store.getSnapshot().status).toBe("signedIn");
    expect(other).toHaveBeenCalled();
  });
});

describe("1.4 a custom fetch is called unbound", () => {
  test("fetch: window.fetch style functions that check their receiver work", async () => {
    const m = mockFetch({ "GET /auth/me": json(200, ME) });
    // Like window.fetch: throws "Illegal invocation" when `this` is some other object.
    function strictFetch(this: unknown, input: string, init: RequestInit) {
      if (this !== undefined && this !== globalThis) throw new TypeError("Illegal invocation");
      return m.fetch(input, init);
    }
    const client = createGoAuthClient({ baseUrl: "", fetch: strictFetch });
    await expect(client.store.init()).resolves.toMatchObject({ status: "signedIn" });
  });
});

describe("1.5 org mutations read the session they caused", () => {
  test("setActive does not resolve with a reload that started before it", async () => {
    const early = deferred<Response>();
    const { client } = setup({
      "GET /auth/me": [() => early.promise, json(200, { ...ME, session: { ...SESSION, activeOrgId: "o1" } })],
      "PUT /auth/orgs/active": json(200, { message: "ok" }),
    });
    const initial = client.store.init(); // in flight, will answer with no active org
    await client.orgs.setActive({ orgId: "o1" });
    expect(client.store.getSnapshot().session?.activeOrgId).toBe("o1");
    early.resolve(json(200, ME));
    await initial;
    expect(client.store.getSnapshot().session?.activeOrgId).toBe("o1");
  });

  test("sessionChanged fires when the active org changes", async () => {
    const { client } = setup({
      "GET /auth/me": [json(200, ME), json(200, { ...ME, session: { ...SESSION, activeOrgId: "o1", lastActiveAt: "x" } })],
      "PUT /auth/orgs/active": json(200, { message: "ok" }),
    });
    const changes = vi.fn();
    client.events.on("sessionChanged", changes);
    await client.store.init();
    await client.orgs.setActive({ orgId: "o1" });
    expect(changes).toHaveBeenCalledTimes(1);
    expect(changes.mock.calls[0]![0]).toMatchObject({ session: { activeOrgId: "o1" }, previous: { id: "s1" } });
  });
});

describe("S3 offline is not signed out", () => {
  test("a network failure on the first load sets state.error; the next load clears it", async () => {
    let offline = true;
    const m = mockFetch({
      "GET /auth/me": () => {
        if (offline) throw new TypeError("offline");
        return json(200, ME);
      },
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await client.store.init();
    expect(client.store.getSnapshot()).toMatchObject({ status: "signedOut", error: { name: "GoAuthNetworkError" } });
    offline = false;
    await client.store.init();
    expect(client.store.getSnapshot()).toMatchObject({ status: "signedIn", error: null });
  });
});

describe("hydrate", () => {
  // hydrate is browser only: a server shares a module-level store between requests.
  beforeEach(() => {
    vi.stubGlobal("window", {});
    vi.stubGlobal("document", {});
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  test("seeds an idle singleton once, without a request", async () => {
    const m = mockFetch();
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    expect(client.store.hydrate({ user: { ...USER, hasPassword: true }, session: SESSION })).toBe(true);
    expect(client.store.getSnapshot().status).toBe("signedIn");
    expect(client.store.getServerSnapshot()).toBe(client.store.getSnapshot());
    await client.store.init();
    expect(m.requests).toHaveLength(0);
    expect(client.store.hydrate({ user: null })).toBe(false);
    expect(client.store.getSnapshot().status).toBe("signedIn");
  });

  test("wins over a first load already in flight", async () => {
    const slow = deferred<Response>();
    const client = createGoAuthClient({ baseUrl: "", fetch: mockFetch({ "GET /auth/me": () => slow.promise }).fetch });
    const loading = client.store.init();
    client.store.hydrate({ user: null });
    slow.resolve(json(200, ME));
    await loading;
    expect(client.store.getSnapshot().status).toBe("signedOut");
  });

  test("outside a browser it changes nothing, and says why once", () => {
    vi.unstubAllGlobals();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const client = createGoAuthClient({ baseUrl: "", fetch: mockFetch().fetch });
    expect(client.store.hydrate({ user: { ...USER, hasPassword: true }, session: SESSION })).toBe(false);
    expect(client.store.hydrate({ user: null })).toBe(false);
    expect(client.store.getSnapshot().status).toBe("loading");
    expect(client.store.getServerSnapshot().status).toBe("loading");
    expect(warn).toHaveBeenCalledTimes(1);
  });

  test("authStateOf renders an initial state without a store", () => {
    expect(authStateOf({ user: { ...USER, hasPassword: true }, session: SESSION })).toMatchObject({
      status: "signedIn",
      isAuthenticated: true,
      user: { id: "u1" },
      session: { id: "s1" },
    });
    expect(authStateOf({ user: null })).toMatchObject({ status: "signedOut", user: null, isAuthenticated: false });
  });
});

describe("transport additions", () => {
  test("errors carry method and path, and messages do not double periods", async () => {
    const m = mockFetch({ "GET /auth/orgs": apiError(503, "organizations_disabled", "Organizations are disabled.") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const err = await client.orgs.list().catch((e: unknown) => e);
    expect(err).toMatchObject({ method: "GET", path: "/auth/orgs" });
    expect((err as Error).message).toMatch(/^Organizations are disabled\. The go-auth server/);
    expect((err as Error).message).not.toContain("..");
  });

  test("requestError reaches client.events", async () => {
    const m = mockFetch({ "POST /auth/login": apiError(401, "credentials_invalid") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const seen = vi.fn();
    client.events.on("requestError", seen);
    await client.signIn.email({ email: "e", password: "p" }).catch(() => {});
    expect(seen).toHaveBeenCalledWith(expect.objectContaining({ method: "POST", path: "/auth/login", error: expect.any(GoAuthError) }));
  });

  test("per-call headers and fetch options; cache can be omitted", async () => {
    const inits: RequestInit[] = [];
    const m = mockFetch({ "GET /auth/me": json(200, ME) });
    const fetch = (input: string, init: RequestInit) => {
      inits.push(init);
      return m.fetch(input, init);
    };
    const client = createGoAuthClient({ baseUrl: "", fetch });
    await client.getSession({ headers: { "X-Trace": "t1" }, fetchOptions: { next: { tags: ["me"] } } });
    expect(new Headers(inits[0]!.headers).get("X-Trace")).toBe("t1");
    expect(inits[0]).toMatchObject({ next: { tags: ["me"] }, cache: "no-store" });
    await createGoAuthClient({ baseUrl: "", fetch, cache: null }).getSession();
    expect(inits[1]).not.toHaveProperty("cache");
  });

  test("client.request calls app routes with CSRF and session handling", async () => {
    const m = mockFetch({
      "POST /projects": json(201, { id: "p1" }),
      "GET /projects": apiError(401, "unauthorized"),
      "GET /auth/me": [json(200, ME), apiError(401, "session_expired")],
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await client.store.init();
    await expect(client.request({ method: "POST", path: "/projects", body: { name: "x" } })).resolves.toEqual({ id: "p1" });
    expect(m.calls().find((r) => r.path === "/projects")?.headers.get("X-CSRF-Token")).toBe("csrf-1");
    const err = await client.request({ method: "GET", path: "/projects" }).catch((e: unknown) => e);
    expect(isGoAuthError(err, "unauthorized")).toBe(true);
    await vi.waitFor(() => expect(client.store.getSnapshot().status).toBe("signedOut"));
  });

  test("endpointOf exposes cache-key metadata", () => {
    const client = createGoAuthClient({ baseUrl: "/api" });
    expect(endpointOf(client.orgs.members.list)).toEqual({
      name: "orgs.members.list",
      method: "GET",
      path: "/auth/orgs/{orgId}/members",
      feature: "organizations",
      permission: { scope: "org", key: null },
      kind: "query",
    });
    expect(endpointOf(client.orgs.setActive)?.kind).toBe("mutation");
    expect(endpointOf(client.oauth.start)).toBeUndefined();
    expect(client.key).toEqual(["go-auth", "app", "/api"]);
  });

  test("a trailing slash on baseUrl names the same backend", () => {
    expect(createGoAuthClient({ baseUrl: "/api/" }).key).toEqual(["go-auth", "app", "/api"]);
    expect(createGoAuthClient({ baseUrl: "https://auth.example.com//" }).key).toEqual(["go-auth", "app", "https://auth.example.com"]);
  });
});

describe("server-side cookies", () => {
  test("forwards cookies, keeps what go-auth set, relays Set-Cookie and sends Origin", async () => {
    const set = vi.fn();
    const seen: Array<string | null> = [];
    const m = mockFetch({
      "GET /auth/csrf-token": () => json(200, { token: "t1" }, { "Set-Cookie": "goauth_csrf=abc; Path=/; HttpOnly" }),
      "POST /auth/logout": (req) => {
        seen.push(req.headers.get("Cookie"), req.headers.get("Origin"));
        return json(200, { step: "sign_in" }, { "Set-Cookie": "goauth_session=; Path=/; Max-Age=0" });
      },
      "GET /auth/me": (req) => {
        seen.push(req.headers.get("Cookie"));
        return apiError(401, "unauthorized");
      },
    });
    const client = createGoAuthClient({
      baseUrl: "http://auth.internal",
      fetch: m.fetch,
      origin: "http://localhost:3100",
      cookies: { get: () => "goauth_session=s; theme=dark", set },
    });
    await client.signOut();
    await client.getSession().catch(() => {});
    expect(seen[0]).toBe("goauth_session=s; theme=dark; goauth_csrf=abc");
    expect(seen[1]).toBe("http://localhost:3100");
    // The cleared session cookie is not sent again.
    expect(seen[2]).toBe("theme=dark; goauth_csrf=abc");
    expect(set).toHaveBeenCalledWith(["goauth_csrf=abc; Path=/; HttpOnly"]);
    expect(set).toHaveBeenCalledWith(["goauth_session=; Path=/; Max-Age=0"]);
  });

  test("warns once when Set-Cookie cannot be relayed", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const m = mockFetch({ "GET /auth/me": () => json(200, ME, { "Set-Cookie": "goauth_session=new; Path=/" }) });
    const client = createGoAuthClient({ baseUrl: "http://auth.internal", fetch: m.fetch, cookies: { get: () => "goauth_session=old" } });
    await client.getSession();
    await client.getSession();
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0]![0]).toMatch(/cannot relay it/);
  });
});

describe("methods over several routes (bindEither)", () => {
  test("every route a method can call requires the same permission, so endpointOf/canCall stay right", async () => {
    const { declarationsOf } = await import("../../src/endpoints/endpoint.js");
    const client = createGoAuthClient({ baseUrl: "" });
    const methods = { "orgs.members.setRole": client.orgs.members.setRole, "admin.users.setRole": client.admin.users.setRole };
    for (const [name, method] of Object.entries(methods)) {
      const defs = declarationsOf(method);
      expect(defs.length, name).toBeGreaterThan(1);
      // canCall reads the scope and key; fallbackRole only applies with org permissions off.
      const { scope, key } = endpointOf(method)!.permission!;
      for (const def of defs) expect(def.permission, `${name} → ${def.name}`).toMatchObject({ scope, key });
    }
  });

  test("orgs.members.setRole's fixed-role route fills orgId/userId from member", async () => {
    const { behavior } = await import("../../src/endpoints/behavior.js");
    const prepared = behavior["orgs.members.setFixedRole"].prepare!({ member: { orgId: "o1", userId: "u1" }, role: "admin" } as never) as unknown as Record<string, unknown>;
    expect(prepared).toMatchObject({ orgId: "o1", userId: "u1" });
  });
});
