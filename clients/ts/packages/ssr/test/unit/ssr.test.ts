import { describe, expect, expectTypeOf, test } from "vitest";
import {
  createReadOnlyAdminClient,
  createReadOnlyClient,
  createServerAdminClient,
  createServerClient,
  getAdminSession,
  getSession,
  GoAuthNetworkError,
  initialStateOf,
  refreshAdminSession,
  refreshSession,
  type FetchLike,
  type GoAuthConfig,
} from "../../src/index.js";

const USER = { id: "u1", email: "ada@example.com", name: "Ada", role: "user", isVerified: true, hasPassword: true };
const SESSION = { id: "s1", userId: "u1", isRevoked: false, expiresAt: "2026-02-01T00:00:00Z", createdAt: "2026-01-01T00:00:00Z" };

interface Seen {
  method: string;
  path: string;
  headers: Headers;
}

function json(status: number, body: unknown, setCookies: string[] = []): Response {
  const headers = new Headers({ "Content-Type": "application/json" });
  for (const cookie of setCookies) headers.append("set-cookie", cookie);
  return new Response(JSON.stringify(body), { status, headers });
}

/** A go-auth stand-in keyed by "METHOD /path"; it records what it received. */
function backend(routes: Record<string, () => Response>) {
  const seen: Seen[] = [];
  const fetch: FetchLike = async (input, init) => {
    const url = new URL(input, "http://go-auth.test");
    const req = { method: init.method ?? "GET", path: url.pathname, headers: new Headers(init.headers) };
    seen.push(req);
    const route = routes[`${req.method} ${req.path}`];
    if (!route) throw new Error(`unexpected ${req.method} ${req.path}`);
    return route();
  };
  return { fetch, seen };
}

const me = () => json(200, { step: "authenticated", user: USER, session: SESSION, hasPassword: true });

/** A generated config from a backend that renamed every go-auth cookie. */
const RENAMED = {
  features: {
    registration: true, invites: false, oauth: false, organizations: false, emailChange: false,
    appPermissions: false, appPermissionManagement: false, orgPermissions: false, orgPermissionManagement: false,
  },
  authentication: {
    emailPassword: true, oauth: false, oauthProviders: [], publicRegistration: true, inviteSignup: false,
    requireEmailVerification: false, requireEmail2FA: false,
  },
  cookies: { session: "app_sid", refresh: "app_rt", adminSession: "adm_sid", adminRefresh: "adm_rt" },
  appPermissions: [],
  orgPermissions: [],
} as const satisfies GoAuthConfig;
const request = (cookie: string | null, init: Record<string, string> = {}) =>
  new Request("https://app.example.com/dashboard", { headers: { ...(cookie ? { cookie } : {}), "user-agent": "Firefox", ...init } });

describe("getSession", () => {
  test("a signed-in visitor: the user and session, from the session cookie alone", async () => {
    const be = backend({ "GET /auth/me": me });
    const result = await getSession(request("goauth_session=tok; goauth_refresh=ref; theme=dark"), {
      baseUrl: "http://go-auth.test",
      fetch: be.fetch,
      clientIp: "203.0.113.7",
    });
    expect(result).toEqual({ status: "signedIn", user: USER, session: SESSION });
    // Never the refresh cookie: go-auth must not rotate a token this call cannot deliver.
    expect(be.seen[0]!.headers.get("cookie")).toBe("goauth_session=tok");
    expect(be.seen[0]!.headers.get("user-agent")).toBe("Firefox");
    expect(be.seen[0]!.headers.get("x-forwarded-for")).toBe("203.0.113.7");
  });

  test("no session cookie costs no request", async () => {
    const be = backend({});
    const options = { baseUrl: "http://go-auth.test", fetch: be.fetch };
    expect((await getSession(request(null), options)).status).toBe("signedOut");
    expect((await getSession(request("goauth_refresh=ref"), options)).status).toBe("refreshRequired");
    expect(be.seen).toHaveLength(0);
  });

  test("an expired session is refreshRequired with a refresh cookie, signedOut without", async () => {
    const expired = () => json(401, { error: "session_expired", message: "Session expired" });
    const be = backend({ "GET /auth/me": expired });
    const options = { baseUrl: "http://go-auth.test", fetch: be.fetch };
    expect((await getSession(request("goauth_session=old; goauth_refresh=ref"), options)).status).toBe("refreshRequired");
    expect((await getSession(request("goauth_session=old"), options)).status).toBe("signedOut");
  });

  test("a revoked session or a banned user is signed out, refresh cookie or not", async () => {
    const options = (reply: () => Response) => ({ baseUrl: "http://go-auth.test", fetch: backend({ "GET /auth/me": reply }).fetch });
    const cookies = request("goauth_session=tok; goauth_refresh=ref");
    expect((await getSession(cookies, options(() => json(401, { error: "session_revoked", message: "" })))).status).toBe("signedOut");
    expect((await getSession(cookies, options(() => json(403, { error: "user_banned", message: "" })))).status).toBe("signedOut");
  });

  test("an unverified address is verificationRequired", async () => {
    const be = backend({ "GET /auth/me": () => json(200, { step: "verify_email", email: "ada@example.com" }) });
    expect(await getSession(request("goauth_session=tok"), { baseUrl: "http://go-auth.test", fetch: be.fetch })).toEqual({
      status: "verificationRequired",
      user: null,
      session: null,
    });
  });

  test("renamed cookies, and plain Headers as input", async () => {
    const be = backend({ "GET /auth/me": me });
    const headers = new Headers({ cookie: "app_sid=tok; app_rt=ref" });
    const result = await getSession(headers, {
      baseUrl: "http://go-auth.test",
      fetch: be.fetch,
      cookieNames: { session: "app_sid", refresh: "app_rt" },
    });
    expect(result.status).toBe("signedIn");
    expect(be.seen[0]!.headers.get("cookie")).toBe("app_sid=tok");
  });

  test("the generated config's cookie names, unless cookieNames overrides them", async () => {
    const be = backend({ "GET /auth/me": me });
    const cookie = "goauth_session=default; app_sid=tok; app_rt=ref; other_sid=x";
    const options = { baseUrl: "http://go-auth.test", fetch: be.fetch, config: RENAMED };
    expect((await getSession(request(cookie), options)).status).toBe("signedIn");
    expect(be.seen[0]!.headers.get("cookie")).toBe("app_sid=tok");
    expect((await getSession(request("app_rt=ref"), options)).status).toBe("refreshRequired");
    await getSession(request(cookie), { ...options, cookieNames: { session: "other_sid" } });
    expect(be.seen[1]!.headers.get("cookie")).toBe("other_sid=x");
    // A config generated before cookies were included: go-auth's defaults.
    const { cookies: _cookies, ...old } = RENAMED;
    await getSession(request(cookie), { ...options, config: old });
    expect(be.seen[2]!.headers.get("cookie")).toBe("goauth_session=default");
  });

  test("a failure that is not about the session throws", async () => {
    const down: FetchLike = async () => {
      throw new TypeError("fetch failed");
    };
    await expect(getSession(request("goauth_session=tok"), { baseUrl: "http://go-auth.test", fetch: down })).rejects.toBeInstanceOf(
      GoAuthNetworkError,
    );
    const broken = backend({ "GET /auth/me": () => json(500, { error: "internal_error", message: "boom" }) });
    await expect(getSession(request("goauth_session=tok"), { baseUrl: "http://go-auth.test", fetch: broken.fetch })).rejects.toMatchObject({
      code: "internal_error",
    });
  });

  test("the user is typed by the generated config", async () => {
    const be = backend({ "GET /auth/me": me });
    const result = await getSession(request("goauth_session=tok"), {
      baseUrl: "http://go-auth.test",
      fetch: be.fetch,
      features: { appPermissions: false },
    });
    if (result.status === "signedIn") {
      expectTypeOf(result.user.role).toEqualTypeOf<"admin" | "user">();
    }
  });
});

describe("createServerClient", () => {
  test("forwards every cookie and relays Set-Cookie into the response headers", async () => {
    const be = backend({
      "GET /auth/csrf-token": () => json(200, { token: "csrf" }, ["goauth_csrf=c1; Path=/; HttpOnly"]),
      "POST /auth/orgs": () => json(201, { id: "o1", name: "Acme", slug: "acme" }, ["goauth_session=new; Path=/; HttpOnly", "goauth_refresh=rot; Path=/; HttpOnly"]),
    });
    const responseHeaders = new Headers();
    const goAuth = createServerClient(request("goauth_session=old; goauth_refresh=ref", { origin: "https://app.example.com" }), {
      baseUrl: "http://go-auth.test",
      fetch: be.fetch,
      setCookie: responseHeaders,
    });
    await goAuth.orgs.create({ name: "Acme", slug: "acme" });
    const write = be.seen.find((r) => r.method === "POST")!;
    expect(write.headers.get("cookie")).toContain("goauth_refresh=ref");
    expect(write.headers.get("origin")).toBe("https://app.example.com");
    expect(write.headers.get("user-agent")).toBe("Firefox");
    // The rotated tokens reach the browser.
    expect(responseHeaders.getSetCookie()).toEqual([
      "goauth_csrf=c1; Path=/; HttpOnly",
      "goauth_session=new; Path=/; HttpOnly",
      "goauth_refresh=rot; Path=/; HttpOnly",
    ]);
  });

  test("a write sends the browser's CSRF cookie as its token, with no bootstrap request", async () => {
    const be = backend({ "POST /auth/orgs": () => json(201, { id: "o1", name: "Acme", slug: "acme" }) });
    const goAuth = createServerClient(request("goauth_session=s; _csrf=from-browser"), {
      baseUrl: "http://go-auth.test",
      fetch: be.fetch,
      setCookie: () => {},
    });
    await goAuth.orgs.create({ name: "Acme", slug: "acme" });
    expect(be.seen.map((r) => `${r.method} ${r.path}`)).toEqual(["POST /auth/orgs"]);
    expect(be.seen[0]?.headers.get("x-csrf-token")).toBe("from-browser");

    // A renamed CSRF cookie is found by the generated config's name.
    const renamed = backend({ "POST /auth/orgs": () => json(201, { id: "o1", name: "Acme", slug: "acme" }) });
    await createServerClient(request("app_sid=s; _csrf=not-go-auth; app_csrf=renamed"), {
      baseUrl: "http://go-auth.test",
      fetch: renamed.fetch,
      setCookie: () => {},
      config: { ...RENAMED, cookies: { ...RENAMED.cookies, csrf: "app_csrf", adminCsrf: "adm_csrf" } } as GoAuthConfig,
    }).request({ method: "POST", path: "/auth/orgs", body: {} });
    expect(renamed.seen[0]?.headers.get("x-csrf-token")).toBe("renamed");
  });

  test("Origin falls back to the request URL, and an explicit origin wins", async () => {
    const routes = {
      "GET /auth/csrf-token": () => json(200, { token: "csrf" }),
      "POST /auth/logout": () => json(200, { step: "sign_in", message: "Logged out" }),
    };
    const fromUrl = backend(routes);
    await createServerClient(request("goauth_session=tok"), { baseUrl: "http://go-auth.test", fetch: fromUrl.fetch, setCookie: () => {} }).signOut();
    expect(fromUrl.seen.find((r) => r.method === "POST")!.headers.get("origin")).toBe("https://app.example.com");

    const explicit = backend(routes);
    await createServerClient(request("goauth_session=tok", { origin: "https://evil.example" }), {
      baseUrl: "http://go-auth.test",
      fetch: explicit.fetch,
      setCookie: () => {},
      origin: "https://app.example.com",
    }).signOut();
    expect(explicit.seen.find((r) => r.method === "POST")!.headers.get("origin")).toBe("https://app.example.com");
  });

  test("a function sink receives the cookies, and the caller's own headers apply", async () => {
    const received: string[][] = [];
    const be = backend({ "GET /auth/me": () => json(200, { step: "authenticated", user: USER, session: SESSION, hasPassword: true }, ["goauth_session=new; Path=/"]) });
    const goAuth = createServerClient(request("goauth_session=old; goauth_refresh=ref"), {
      baseUrl: "http://go-auth.test",
      fetch: be.fetch,
      setCookie: (cookies) => void received.push(cookies),
      headers: { "X-Trace": "t1", "User-Agent": "override" },
    });
    await goAuth.getSession();
    expect(received).toEqual([["goauth_session=new; Path=/"]]);
    expect(be.seen[0]!.headers.get("x-trace")).toBe("t1");
    expect(be.seen[0]!.headers.get("user-agent")).toBe("override");
  });
});

describe("createReadOnlyClient", () => {
  const ACCESS = { role: { id: "r1", slug: "editor" }, isFullAccess: false, permissionKeys: ["projects.read"], assignmentRevision: 1, revision: 1 };

  test("reads with the session cookie alone, and permission checks work", async () => {
    const be = backend({ "GET /auth/orgs/o1/access": () => json(200, ACCESS, ["goauth_csrf=c1; Path=/"]) });
    const goAuth = createReadOnlyClient(request("goauth_session=tok; goauth_refresh=ref; theme=dark"), {
      baseUrl: "http://go-auth.test",
      fetch: be.fetch,
      clientIp: "203.0.113.7",
    });
    const access = await goAuth.orgs.getAccess({ orgId: "o1" });
    expect(access.can("projects.read")).toBe(true);
    expect(access.can("projects.manage")).toBe(false);
    expect(be.seen[0]!.headers.get("cookie")).toBe("goauth_session=tok");
    expect(be.seen[0]!.headers.get("x-forwarded-for")).toBe("203.0.113.7");
  });

  test("without a session cookie it sends no cookie at all", async () => {
    const be = backend({ "GET /auth/orgs/o1/access": () => json(401, { error: "unauthorized", message: "" }) });
    const goAuth = createReadOnlyClient(request("goauth_refresh=ref"), { baseUrl: "http://go-auth.test", fetch: be.fetch });
    await expect(goAuth.orgs.getAccess({ orgId: "o1" })).rejects.toMatchObject({ code: "unauthorized" });
    expect(be.seen[0]!.headers.get("cookie")).toBeNull();
  });

  test("rejects writes before they reach go-auth", async () => {
    const be = backend({ "GET /auth/csrf-token": () => json(200, { token: "csrf" }) });
    const seenByHook: string[] = [];
    const goAuth = createReadOnlyClient(request("goauth_session=tok"), {
      baseUrl: "http://go-auth.test",
      fetch: be.fetch,
      onRequest: ({ method }) => void seenByHook.push(method),
    });
    await expect(goAuth.orgs.create({ name: "Acme", slug: "acme" })).rejects.toThrow(/createReadOnlyClient cannot send POST.*createServerClient/);
    expect(be.seen.some((r) => r.method === "POST")).toBe(false);
    // The caller's own hook still runs for reads.
    expect(seenByHook).toEqual(["GET"]);
  });
});

describe("refreshSession", () => {
  test("refreshes an expired session: cookies to the browser, and the updated Cookie header for this request", async () => {
    const be = backend({
      "GET /auth/me": () =>
        json(200, { step: "authenticated", user: USER, session: SESSION, hasPassword: true }, [
          "goauth_session=new; Path=/; HttpOnly",
          "goauth_refresh=rot; Path=/; HttpOnly",
        ]),
    });
    const headers = new Headers();
    const result = await refreshSession(request("goauth_refresh=ref; theme=dark"), {
      baseUrl: "http://go-auth.test",
      fetch: be.fetch,
      setCookie: headers,
    });
    expect(result).toEqual({ status: "signedIn", user: USER, session: SESSION, cookie: "goauth_refresh=rot; theme=dark; goauth_session=new" });
    // The refresh cookie went to go-auth: this call can deliver the rotated pair.
    expect(be.seen[0]!.headers.get("cookie")).toBe("goauth_refresh=ref; theme=dark");
    expect(headers.getSetCookie()).toEqual(["goauth_session=new; Path=/; HttpOnly", "goauth_refresh=rot; Path=/; HttpOnly"]);
    expect(initialStateOf(result)).toEqual({ user: USER, session: SESSION });
  });

  test("a valid session changes nothing", async () => {
    const be = backend({ "GET /auth/me": me });
    const headers = new Headers();
    const result = await refreshSession(request("goauth_session=tok; goauth_refresh=ref"), { baseUrl: "http://go-auth.test", fetch: be.fetch, setCookie: headers });
    expect(result.status).toBe("signedIn");
    expect(result.cookie).toBe("goauth_session=tok; goauth_refresh=ref");
    expect(headers.getSetCookie()).toEqual([]);
  });

  test("no cookies cost no request", async () => {
    const be = backend({});
    const result = await refreshSession(request("theme=dark"), { baseUrl: "http://go-auth.test", fetch: be.fetch, setCookie: () => {} });
    expect(result).toEqual({ status: "signedOut", user: null, session: null, cookie: "theme=dark" });
    expect(be.seen).toHaveLength(0);
  });

  test("a failed refresh is signed out, with go-auth's cleared cookies applied", async () => {
    const be = backend({
      "GET /auth/me": () =>
        json(401, { error: "session_expired", message: "" }, ["goauth_session=; Path=/; Max-Age=0", "goauth_refresh=; Path=/; Max-Age=0"]),
    });
    const headers = new Headers();
    const result = await refreshSession(request("goauth_session=old; goauth_refresh=reused; theme=dark"), {
      baseUrl: "http://go-auth.test",
      fetch: be.fetch,
      setCookie: headers,
    });
    expect(result).toEqual({ status: "signedOut", user: null, session: null, cookie: "theme=dark" });
    expect(headers.getSetCookie()).toHaveLength(2);
  });

  test("an unverified address is verificationRequired; other failures throw", async () => {
    const unverified = backend({ "GET /auth/me": () => json(200, { step: "verify_email", email: "ada@example.com" }) });
    const options = { baseUrl: "http://go-auth.test", setCookie: () => {} };
    expect((await refreshSession(request("goauth_session=tok"), { ...options, fetch: unverified.fetch })).status).toBe("verificationRequired");
    const broken = backend({ "GET /auth/me": () => json(500, { error: "internal_error", message: "boom" }) });
    await expect(refreshSession(request("goauth_session=tok"), { ...options, fetch: broken.fetch })).rejects.toMatchObject({ code: "internal_error" });
  });
});

describe("admin session", () => {
  const ADMIN_USER = { ...USER, role: "admin" };
  const adminMe = () => json(200, { step: "authenticated", user: ADMIN_USER, session: SESSION, hasPassword: true });

  test("getAdminSession reads the admin cookie, as the admin session", async () => {
    const be = backend({ "GET /auth/me": adminMe });
    const result = await getAdminSession(request("goauth_session=app; goauth_admin_session=adm; goauth_admin_refresh=ref"), {
      baseUrl: "http://go-auth.test",
      fetch: be.fetch,
    });
    expect(result).toEqual({ status: "signedIn", user: ADMIN_USER, session: SESSION });
    expect(be.seen[0]!.headers.get("cookie")).toBe("goauth_admin_session=adm");
    expect(be.seen[0]!.headers.get("x-goauth-session")).toBe("admin");
    // The app cookie alone is no admin session.
    expect((await getAdminSession(request("goauth_session=app"), { baseUrl: "http://go-auth.test", fetch: be.fetch })).status).toBe("signedOut");
    expect(
      (await getAdminSession(request("goauth_admin_refresh=ref"), { baseUrl: "http://go-auth.test", fetch: be.fetch })).status,
    ).toBe("refreshRequired");
  });

  test("the admin helpers use the config's admin cookie names", async () => {
    const be = backend({ "GET /auth/me": adminMe });
    const options = { baseUrl: "http://go-auth.test", fetch: be.fetch, config: RENAMED };
    const result = await getAdminSession(request("app_sid=app; adm_sid=adm; adm_rt=ref"), options);
    expect(result.status).toBe("signedIn");
    expect(be.seen[0]!.headers.get("cookie")).toBe("adm_sid=adm");
    expect((await getAdminSession(request("adm_rt=ref"), options)).status).toBe("refreshRequired");
    expect((await refreshAdminSession(request(null), { ...options, setCookie: new Headers() })).status).toBe("signedOut");
    expect(be.seen).toHaveLength(1);
  });

  test("createReadOnlyAdminClient reads, and rejects writes", async () => {
    const be = backend({
      "GET /admin/users": () => json(200, { users: [ADMIN_USER] }),
      "GET /auth/csrf-token": () => json(200, { token: "csrf" }),
    });
    const goAuth = createReadOnlyAdminClient(request("goauth_admin_session=adm; goauth_admin_refresh=ref"), { baseUrl: "http://go-auth.test", fetch: be.fetch });
    expect((await goAuth.admin.users.list()).users).toHaveLength(1);
    expect(be.seen[0]!.headers.get("cookie")).toBe("goauth_admin_session=adm");
    await expect(goAuth.signOut()).rejects.toThrow(/createReadOnlyAdminClient cannot send POST.*createServerAdminClient/);
  });

  test("createServerAdminClient and refreshAdminSession relay the admin cookies", async () => {
    const be = backend({
      "GET /auth/me": () => json(200, { step: "authenticated", user: ADMIN_USER, session: SESSION, hasPassword: true }, ["goauth_admin_session=new; Path=/"]),
    });
    const headers = new Headers();
    const result = await refreshAdminSession(request("goauth_admin_refresh=ref"), { baseUrl: "http://go-auth.test", fetch: be.fetch, setCookie: headers });
    expect(result.status).toBe("signedIn");
    expect(result.cookie).toBe("goauth_admin_refresh=ref; goauth_admin_session=new");
    expect(be.seen[0]!.headers.get("x-goauth-session")).toBe("admin");
    expect(headers.getSetCookie()).toEqual(["goauth_admin_session=new; Path=/"]);

    const sink = new Headers();
    await createServerAdminClient(request("goauth_admin_refresh=ref"), { baseUrl: "http://go-auth.test", fetch: be.fetch, setCookie: sink }).getSession();
    expect(sink.getSetCookie()).toEqual(["goauth_admin_session=new; Path=/"]);
    expect(be.seen[1]!.headers.get("x-goauth-session")).toBe("admin");
  });
});

describe("initialStateOf", () => {
  test("hydrates signed in and signed out; leaves the rest to the browser", () => {
    expect(initialStateOf({ status: "signedIn", user: { ...USER, role: "user" as const }, session: SESSION })).toEqual({ user: USER, session: SESSION });
    expect(initialStateOf({ status: "signedOut", user: null, session: null })).toEqual({ user: null });
    expect(initialStateOf({ status: "refreshRequired", user: null, session: null })).toBeUndefined();
    expect(initialStateOf({ status: "verificationRequired", user: null, session: null })).toBeUndefined();
  });
});
