import { beforeEach, describe, expect, test, vi } from "vitest";
import { NextRequest } from "next/server.js";
import type { FetchLike } from "@go-auth/ssr";
import type { SetCookie } from "@go-auth/ssr";

// Next.js sets this global before loading app code; its request store (which
// `client()` reads to tell a page render from a server action) needs it.
vi.hoisted(async () => {
  const { AsyncLocalStorage } = await import("node:async_hooks");
  (globalThis as { AsyncLocalStorage?: unknown }).AsyncLocalStorage = AsyncLocalStorage;
});

// The request Next.js is handling, as `next/headers` and `redirect` see it.
const next = vi.hoisted(() => ({
  headers: new Headers(),
  jar: [] as SetCookie[],
  redirects: [] as string[],
}));

vi.mock("next/headers.js", () => ({
  headers: async () => next.headers,
  cookies: async () => ({ set: (cookie: SetCookie) => void next.jar.push(cookie) }),
}));

vi.mock("next/navigation.js", () => ({
  redirect: (url: string): never => {
    next.redirects.push(url);
    throw new Error(`NEXT_REDIRECT ${url}`);
  },
}));

const { createGoAuthServer, parseSetCookie, PATH_HEADER } = await import("../src/server/index.js");
const { nextCookieOf } = await import("../src/server/cookies.js");
const { seal, SESSION_HEADER, unseal } = await import("../src/server/handoff.js");
const { workUnitAsyncStorage } = await import("next/dist/server/app-render/work-unit-async-storage.external.js");

/** Runs `fn` as Next.js runs code in a request phase: "render" for a page, "action" for a server action or route handler. */
function inPhase<T>(phase: "render" | "action" | "after", fn: () => Promise<T>): Promise<T> {
  return workUnitAsyncStorage.run({ type: "request", phase } as never, fn);
}

const USER = { id: "u1", email: "ada@example.com", name: "Ada", role: "user", isVerified: true, hasPassword: true };
const SESSION = { id: "s1", userId: "u1", isRevoked: false, expiresAt: "2026-02-01T00:00:00Z", createdAt: "2026-01-01T00:00:00Z" };

function json(status: number, body: unknown, setCookies: string[] = []): Response {
  const headers = new Headers({ "Content-Type": "application/json" });
  for (const cookie of setCookies) headers.append("set-cookie", cookie);
  return new Response(JSON.stringify(body), { status, headers });
}

const me = (setCookies: string[] = []) => () => json(200, { step: "authenticated", user: USER, session: SESSION, hasPassword: true }, setCookies);
const unauthorized = () => json(401, { error: "unauthorized", message: "unauthorized" });

/** A go-auth stand-in keyed by "METHOD /path"; it records the URLs it was sent. */
function backend(routes: Record<string, () => Response>) {
  const seen: { url: string; method: string; headers: Headers }[] = [];
  const fetch: FetchLike = async (input, init) => {
    const url = new URL(input);
    seen.push({ url: url.toString(), method: init.method ?? "GET", headers: new Headers(init.headers) });
    const route = routes[`${init.method ?? "GET"} ${url.pathname}`];
    if (!route) throw new Error(`unexpected ${init.method ?? "GET"} ${url.pathname}`);
    return route();
  };
  return { fetch, seen };
}

beforeEach(() => {
  next.headers = new Headers();
  next.jar = [];
  next.redirects = [];
});

describe("server components", () => {
  test("a path baseUrl is reached on this server's own origin, never the Host header's", async () => {
    const be = backend({ "GET /api/auth/me": me() });
    next.headers = new Headers({ cookie: "goauth_session=tok", host: "evil.example" });
    const goAuth = createGoAuthServer({ baseUrl: "/api", fetch: be.fetch });
    const result = await goAuth.getSession();
    expect(result.status).toBe("signedIn");
    expect(be.seen[0]!.url).toBe(`http://localhost:${process.env.PORT || 3000}/api/auth/me`);

    const other = createGoAuthServer({ baseUrl: "/api", serverOrigin: "http://127.0.0.1:4000", fetch: be.fetch });
    await other.getSession();
    expect(be.seen[1]!.url).toBe("http://127.0.0.1:4000/api/auth/me");
  });

  test("initialState hands the signed-in user to the provider", async () => {
    const be = backend({ "GET /auth/me": me() });
    next.headers = new Headers({ cookie: "goauth_session=tok" });
    const goAuth = createGoAuthServer({ baseUrl: "http://go-auth.test", fetch: be.fetch });
    expect(await goAuth.initialState()).toEqual({ user: USER, session: SESSION });
  });

  test("requireSession returns the session, or redirects to sign-in with the page to come back to", async () => {
    const be = backend({ "GET /auth/me": me() });
    const goAuth = createGoAuthServer({ baseUrl: "http://go-auth.test", fetch: be.fetch, signInPath: "/sign-in" });

    next.headers = new Headers({ cookie: "goauth_session=tok" });
    expect((await goAuth.requireSession()).user).toEqual(USER);

    // proxy set the page being rendered.
    next.headers = new Headers({ [PATH_HEADER]: "/orgs/1?tab=members" });
    await expect(goAuth.requireSession()).rejects.toThrow("NEXT_REDIRECT");
    expect(next.redirects).toEqual(["/sign-in?next=%2Forgs%2F1%3Ftab%3Dmembers"]);

    // An expired session the page cannot refresh goes to sign-in too, whose browser client refreshes it.
    next.headers = new Headers({ cookie: "goauth_refresh=ref" });
    await expect(goAuth.requireSession("/settings")).rejects.toThrow("NEXT_REDIRECT");
    expect(next.redirects[1]).toBe("/sign-in?next=%2Fsettings");
  });

  test("clientIp is read from the request's headers on each call", async () => {
    const be = backend({ "GET /auth/me": me() });
    next.headers = new Headers({ cookie: "goauth_session=tok", "x-real-ip": "203.0.113.7" });
    const goAuth = createGoAuthServer({ baseUrl: "http://go-auth.test", fetch: be.fetch, clientIp: (h) => h.get("x-real-ip") ?? undefined });
    await goAuth.getSession();
    expect(be.seen[0]!.headers.get("x-forwarded-for")).toBe("203.0.113.7");
  });

  // React's cache() shares the client across a render's components; outside
  // a render (this test) each call creates one, so this checks one client.
  test("readOnlyClient sends identical reads once, and rejects writes", async () => {
    const be = backend({
      "GET /auth/orgs": () => json(200, { orgs: [{ id: "o1" }], total: 1 }),
      "GET /auth/csrf-token": () => json(200, { token: "csrf" }),
    });
    next.headers = new Headers({ cookie: "goauth_session=tok; goauth_refresh=ref" });
    const goAuth = createGoAuthServer({ baseUrl: "http://go-auth.test", fetch: be.fetch });
    const reader = await goAuth.readOnlyClient();
    const [a, b] = await Promise.all([reader.orgs.list({ limit: 100 }), reader.orgs.list({ limit: 100 })]);
    expect(a).toEqual(b);
    expect(be.seen).toHaveLength(1);
    expect(be.seen[0]!.headers.get("cookie")).toBe("goauth_session=tok");
    await reader.orgs.list({ limit: 20 });
    expect(be.seen).toHaveLength(2);
    await expect(reader.orgs.create({ name: "Acme" })).rejects.toThrow(/cannot send POST/);
  });
});

describe("server actions", () => {
  test("client() stores go-auth's cookies through cookies()", async () => {
    const be = backend({
      "GET /auth/me": me([
        "goauth_session=new; Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Lax",
        "goauth_refresh=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly",
      ]),
    });
    next.headers = new Headers({ cookie: "goauth_refresh=ref", origin: "http://localhost:3000" });
    const goAuth = createGoAuthServer({ baseUrl: "http://go-auth.test", fetch: be.fetch });
    const client = await goAuth.client();
    await client.getSession();
    expect(be.seen[0]!.headers.get("cookie")).toBe("goauth_refresh=ref");
    expect(next.jar).toEqual([
      { name: "goauth_session", value: "new", path: "/", maxAge: 900, httpOnly: true, secure: true, sameSite: "lax" },
      { name: "goauth_refresh", value: "", path: "/", expires: new Date(0), httpOnly: true },
    ]);
  });

  test("client() rejects while a page renders, before anything is sent", async () => {
    const be = backend({ "GET /auth/me": me() });
    next.headers = new Headers({ cookie: "goauth_session=tok; goauth_refresh=ref" });
    const goAuth = createGoAuthServer({ baseUrl: "http://go-auth.test", fetch: be.fetch });
    await expect(inPhase("render", () => goAuth.client())).rejects.toThrow(/only in server actions and route handlers.*readOnlyClient/);
    await expect(inPhase("after", () => goAuth.client())).rejects.toThrow(/readOnlyClient/);
    expect(be.seen).toHaveLength(0);
    // Server actions and route handlers run in the "action" phase.
    const client = await inPhase("action", () => goAuth.client());
    await client.getSession();
    expect(be.seen).toHaveLength(1);
  });

  test("client() explains a cookie Next.js refused to store", async () => {
    const be = backend({ "GET /auth/me": me(["goauth_session=new; Path=/; HttpOnly"]) });
    next.headers = new Headers({ cookie: "goauth_refresh=ref" });
    const goAuth = createGoAuthServer({ baseUrl: "http://go-auth.test", fetch: be.fetch });
    // No request store: the phase is unknown, so the client is created.
    const client = await goAuth.client();
    const refused = new Error("Cookies can only be modified in a Server Action or Route Handler.");
    const jarSet = vi.spyOn(next.jar, "push").mockImplementation(() => {
      throw refused;
    });
    try {
      await expect(client.getSession()).rejects.toMatchObject({
        message: expect.stringMatching(/readOnlyClient.*goauth_session cookie was not stored/),
        cause: refused,
      });
    } finally {
      jarSet.mockRestore();
    }
  });
});

describe("proxy", () => {
  const page = (path: string, cookie?: string) =>
    new NextRequest(`http://localhost:3000${path}`, { headers: cookie ? { cookie } : {} });

  test("go-auth's own path passes through without a session check", async () => {
    const be = backend({});
    const proxy = createGoAuthServer({ baseUrl: "/api", fetch: be.fetch }).proxy({ protect: ["/"] });
    const response = await proxy(page("/api/auth/me", "goauth_session=tok"));
    expect(response.headers.get("x-middleware-next")).toBe("1");
    expect(be.seen).toHaveLength(0);
  });

  test("a signed-out visitor is sent from a protected page to sign-in, and back after", async () => {
    const be = backend({});
    const proxy = createGoAuthServer({ baseUrl: "http://go-auth.test", fetch: be.fetch }).proxy({ protect: ["/orgs"] });
    const response = await proxy(page("/orgs/1?tab=members"));
    expect(response.status).toBe(307);
    expect(response.headers.get("location")).toBe("http://localhost:3000/login?next=%2Forgs%2F1%3Ftab%3Dmembers");

    // Pages outside `protect` (and look-alike paths) are left alone.
    for (const path of ["/", "/orgsx"]) {
      expect((await proxy(page(path))).headers.get("x-middleware-next")).toBe("1");
    }
  });

  test("an expired session is refreshed: the browser and the page both get the new cookies", async () => {
    const be = backend({ "GET /auth/me": me(["goauth_session=fresh; Path=/; HttpOnly", "goauth_refresh=rotated; Path=/; HttpOnly"]) });
    const proxy = createGoAuthServer({ baseUrl: "http://go-auth.test", fetch: be.fetch }).proxy({ protect: ["/orgs"] });
    const response = await proxy(page("/orgs", "goauth_refresh=old; theme=dark"));

    expect(response.headers.get("x-middleware-next")).toBe("1");
    expect(response.headers.getSetCookie()).toEqual(["goauth_session=fresh; Path=/; HttpOnly", "goauth_refresh=rotated; Path=/; HttpOnly"]);
    // The request the page sees carries the replaced cookies and the page's path.
    const overridden = response.headers.get("x-middleware-override-headers")!.split(",");
    expect(overridden).toContain("cookie");
    expect(response.headers.get("x-middleware-request-cookie")).toBe("goauth_refresh=rotated; theme=dark; goauth_session=fresh");
    expect(response.headers.get(`x-middleware-request-${PATH_HEADER}`)).toBe("/orgs");
  });

  test("the page reuses the session proxy checked: one request to go-auth per page", async () => {
    const be = backend({ "GET /auth/me": me() });
    const goAuth = createGoAuthServer({ baseUrl: "http://go-auth.test", fetch: be.fetch });
    const response = await goAuth.proxy({ protect: ["/orgs"] })(page("/orgs", "goauth_session=tok"));
    expect(be.seen).toHaveLength(1);

    // Next.js renders the page with the request headers proxy set.
    next.headers = new Headers({ cookie: "goauth_session=tok", [SESSION_HEADER]: response.headers.get(`x-middleware-request-${SESSION_HEADER}`)! });
    expect(await goAuth.getSession()).toEqual({ status: "signedIn", user: USER, session: SESSION });
    expect(be.seen).toHaveLength(1);
  });

  test("a session header the visitor sent, or an old one, is not trusted", async () => {
    const be = backend({ "GET /auth/me": unauthorized });
    const goAuth = createGoAuthServer({ baseUrl: "http://go-auth.test", fetch: be.fetch });
    const forged = `${btoa(JSON.stringify({ session: { status: "signedIn", user: USER, session: SESSION }, expires: Date.now() + 60_000 }))}.AAAA`;
    next.headers = new Headers({ cookie: "goauth_session=tok", [SESSION_HEADER]: forged });
    expect((await goAuth.getSession()).status).toBe("signedOut");
    expect(be.seen).toHaveLength(1);

    // A genuine value is good for these cookies only, and expires within seconds.
    const now = performance.timeOrigin + performance.now();
    const sealed = await seal({ status: "signedIn" }, "goauth_session=tok");
    expect(await unseal(sealed, "goauth_session=tok")).toEqual({ status: "signedIn" });
    expect(await unseal(sealed, "goauth_session=other")).toBeUndefined();
    expect(await unseal(sealed, "goauth_session=tok", now + 60_000)).toBeUndefined();
  });

  test("a signed-in user leaves guest-only pages for ?next= on this site, else afterSignIn", async () => {
    const be = backend({ "GET /auth/me": me() });
    const proxy = createGoAuthServer({ baseUrl: "http://go-auth.test", fetch: be.fetch }).proxy({ guestOnly: ["/login"], afterSignIn: "/orgs" });
    const back = await proxy(page("/login?next=%2Forgs%2F2", "goauth_session=tok"));
    expect(back.headers.get("location")).toBe("http://localhost:3000/orgs/2");
    const offsite = await proxy(page("/login?next=https%3A%2F%2Fevil.example", "goauth_session=tok"));
    expect(offsite.headers.get("location")).toBe("http://localhost:3000/orgs");
  });

  test("a visitor go-auth does not know sees guest-only pages", async () => {
    const be = backend({ "GET /auth/me": unauthorized });
    const proxy = createGoAuthServer({ baseUrl: "http://go-auth.test", fetch: be.fetch }).proxy({ guestOnly: ["/login"] });
    const response = await proxy(page("/login", "goauth_session=gone"));
    expect(response.headers.get("x-middleware-next")).toBe("1");
  });

  test("when go-auth cannot be reached the request continues unchanged", async () => {
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    const fetch: FetchLike = async () => {
      throw new TypeError("fetch failed");
    };
    const proxy = createGoAuthServer({ baseUrl: "http://go-auth.test", fetch }).proxy({ protect: ["/orgs"] });
    const response = await proxy(page("/orgs", "goauth_session=tok"));
    expect(response.headers.get("x-middleware-next")).toBe("1");
    expect(error).toHaveBeenCalledOnce();
    error.mockRestore();
  });
});

describe("cookies for Next.js", () => {
  test("nextCookieOf reads every attribute and decodes the value once", () => {
    expect(nextCookieOf("a=b%20c; Domain=example.com; Path=/x; SameSite=None; Secure; Partitioned")).toEqual({
      name: "a",
      value: "b c",
      domain: "example.com",
      path: "/x",
      sameSite: "none",
      secure: true,
      partitioned: true,
    });
    expect(nextCookieOf("novalue")).toBeNull();
    expect(nextCookieOf("a=%E0%A4%A")).toMatchObject({ value: "%E0%A4%A" }); // not decodable: kept
  });

  test("parseSetCookie is @go-auth/client's, re-exported: the value as sent", () => {
    expect(parseSetCookie("a=b%20c; Path=/")).toEqual({ name: "a", value: "b%20c", path: "/" });
  });
});
