import { describe, expect, test, vi } from "vitest";
import {
  createGoAuthClient,
  errorMessage,
  GoAuthError,
  GoAuthFeatureDisabledError,
  GoAuthNetworkError,
  isFeatureDisabled,
  isGoAuthError,
  isNetworkError,
} from "../../src/index.js";
import { createGoAuthAdminClient } from "../../src/admin.js";
import { apiError, json, mockFetch, ME, USER } from "./mock.js";

describe("requests", () => {
  test("GET sends credentials and no CSRF header", async () => {
    const m = mockFetch({ "GET /auth/me": json(200, ME) });
    const init = vi.fn();
    const client = createGoAuthClient({
      baseUrl: "/api/",
      fetch: async (url, i) => {
        init(i);
        return m.fetch(url, i);
      },
    });
    await client.getSession();
    const [req] = m.requests;
    expect(req?.url).toBe("/api/auth/me");
    expect(req?.headers.get("X-CSRF-Token")).toBeNull();
    expect(req?.headers.get("Accept")).toBe("application/json");
    expect(init.mock.calls[0]?.[0]).toMatchObject({ credentials: "include", cache: "no-store" });
  });

  test("query strings skip undefined and empty values", async () => {
    const m = mockFetch({ "GET /auth/orgs": json(200, { orgs: null, limit: 20, offset: 0 }) });
    const client = createGoAuthClient({ baseUrl: "https://api.example.com", fetch: m.fetch });
    const res = await client.orgs.list({ limit: 5, search: "", orderBy: "name" });
    expect(m.requests[0]?.url).toBe("https://api.example.com/auth/orgs?limit=5&orderBy=name");
    expect(res.orgs).toEqual([]); // Go's null slice is normalized
  });

  test("path parameters are encoded", async () => {
    const m = mockFetch({ "DELETE /auth/sessions/a%2Fb": json(200, { message: "ok" }) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await client.sessions.revoke({ sessionId: "a/b" });
    expect(m.calls()[0]?.path).toBe("/auth/sessions/a%2Fb");
  });

  test("204 resolves undefined", async () => {
    const m = mockFetch({ "DELETE /auth/email/change/r1": new Response(null, { status: 204 }) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await expect(client.email.change.cancel({ requestId: "r1" })).resolves.toBeUndefined();
  });

  test("revision becomes a strong If-Match tag", async () => {
    const m = mockFetch({ "PUT /auth/orgs/o1/authorization/roles/r1/permissions": json(200, {}) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await client.orgs.roles.setPermissions({ role: { orgId: "o1", id: "r1", revision: 3 }, permissionKeys: ["a"] });
    expect(m.calls()[0]?.headers.get("If-Match")).toBe('"3"');
    expect(m.calls()[0]?.body).toEqual({ permissionKeys: ["a"] });
  });

  test("hooks see every request and a clone of every response", async () => {
    const m = mockFetch({ "GET /auth/me": json(200, ME) });
    const seen: string[] = [];
    const client = createGoAuthClient({
      baseUrl: "",
      fetch: m.fetch,
      headers: () => ({ "X-App": "1" }),
      onRequest: ({ headers, url }) => {
        headers.set("Cookie", "forwarded=1");
        seen.push(`req ${url}`);
      },
      onResponse: async ({ response }) => {
        seen.push(`res ${(await response.json()).user.id}`);
      },
    });
    const me = await client.getSession();
    expect(me.step).toBe("authenticated");
    expect(seen).toEqual(["req /auth/me", "res u1"]);
    expect(m.requests[0]?.headers.get("Cookie")).toBe("forwarded=1");
    expect(m.requests[0]?.headers.get("X-App")).toBe("1");
  });
});

describe("CSRF", () => {
  test("concurrent first writes share one bootstrap", async () => {
    const m = mockFetch({
      "POST /auth/forgot-password": json(200, { message: "ok" }),
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await Promise.all([
      client.password.forgot({ email: "a@example.com" }),
      client.password.forgot({ email: "b@example.com" }),
      client.password.forgot({ email: "c@example.com" }),
    ]);
    expect(m.csrfBootstraps()).toBe(1);
    for (const call of m.calls()) expect(call.headers.get("X-CSRF-Token")).toBe("csrf-1");
  });

  test("a rotated token from any response is used next", async () => {
    const m = mockFetch({
      "POST /auth/change-password": json(200, { message: "ok" }, { "X-CSRF-Token": "rotated" }),
      "POST /auth/forgot-password": json(200, { message: "ok" }),
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await client.password.change({ oldPassword: "a", newPassword: "b" });
    await client.password.forgot({ email: "a@example.com" });
    expect(m.calls()[1]?.headers.get("X-CSRF-Token")).toBe("rotated");
    expect(m.csrfBootstraps()).toBe(1);
  });

  test("a reserved CSRF error retries once with a fresh token", async () => {
    const m = mockFetch({
      "POST /auth/forgot-password": [apiError(403, "csrf_token_invalid"), json(200, { message: "ok" })],
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await expect(client.password.forgot({ email: "a@example.com" })).resolves.toEqual({ message: "ok" });
    expect(m.csrfBootstraps()).toBe(2);
    expect(m.calls().map((c) => c.headers.get("X-CSRF-Token"))).toEqual(["csrf-1", "csrf-2"]);
  });

  test("never retries more than once", async () => {
    const m = mockFetch({ "POST /auth/forgot-password": apiError(403, "csrf_token_mismatch") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await expect(client.password.forgot({ email: "a@example.com" })).rejects.toMatchObject({ code: "csrf_token_mismatch" });
    expect(m.calls()).toHaveLength(2);
  });

  test("other 403s are not retried", async () => {
    const m = mockFetch({ "POST /auth/orgs": apiError(403, "csrf_origin_denied") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await expect(client.orgs.create({ name: "a", slug: "a" })).rejects.toMatchObject({ code: "csrf_origin_denied" });
    expect(m.calls()).toHaveLength(1);
  });

  test("instances never share tokens", async () => {
    const m = mockFetch({ "POST /auth/forgot-password": json(200, { message: "ok" }) });
    const a = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const b = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await a.password.forgot({ email: "a@example.com" });
    await b.password.forgot({ email: "a@example.com" });
    expect(m.csrfBootstraps()).toBe(2);
  });

  test("the admin client sends the session context on every request", async () => {
    const m = mockFetch({ "POST /auth/admin/login": json(200, { step: "authenticated", user: USER }) });
    const admin = createGoAuthAdminClient({ baseUrl: "", fetch: m.fetch });
    await admin.signIn.email({ email: "a@example.com", password: "x" });
    expect(m.requests).toHaveLength(2);
    for (const req of m.requests) expect(req.headers.get("X-GoAuth-Session")).toBe("admin");
  });

  test("a bootstrap without a token fails clearly", async () => {
    const m = mockFetch({ "GET /auth/csrf-token": json(200, {}) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await expect(client.password.forgot({ email: "a@example.com" })).rejects.toMatchObject({ code: "unexpected_response" });
  });
});

describe("errors", () => {
  test("the envelope becomes a GoAuthError", async () => {
    const m = mockFetch({ "POST /auth/login": apiError(401, "credentials_invalid", "Invalid email or password") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const err = await client.signIn.email({ email: "a@example.com", password: "x" }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(GoAuthError);
    expect(err).toMatchObject({ code: "credentials_invalid", status: 401, message: "Invalid email or password" });
    expect(isGoAuthError(err, "credentials_invalid")).toBe(true);
    expect(isGoAuthError(err, "user_banned")).toBe(false);
  });

  test("Retry-After seconds and dates", async () => {
    const m = mockFetch({
      "POST /auth/login": [
        apiError(429, "rate_limit_exceeded", "slow down", { "Retry-After": "42" }),
        apiError(429, "rate_limit_exceeded", "slow down", { "Retry-After": new Date(Date.now() + 10_000).toUTCString() }),
      ],
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const a = await client.signIn.email({ email: "a", password: "b" }).then(() => { throw new Error("expected rejection"); }, (e: GoAuthError) => e);
    const b = await client.signIn.email({ email: "a", password: "b" }).then(() => { throw new Error("expected rejection"); }, (e: GoAuthError) => e);
    expect(a.retryAfter).toBe(42);
    expect(b.retryAfter).toBeGreaterThanOrEqual(9);
    expect(b.retryAfter).toBeLessThanOrEqual(11);
  });

  test("a non-JSON error page becomes unexpected_response", async () => {
    const m = mockFetch({ "GET /auth/me": new Response("<h1>Bad gateway</h1>", { status: 502 }) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await expect(client.getSession()).rejects.toMatchObject({ code: "unexpected_response", status: 502 });
  });

  test("a non-JSON success is rejected", async () => {
    const m = mockFetch({ "GET /auth/me": new Response("<html>", { status: 200 }) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await expect(client.getSession()).rejects.toMatchObject({ code: "unexpected_response", status: 200 });
  });

  test("network failures become GoAuthNetworkError", async () => {
    const client = createGoAuthClient({
      baseUrl: "",
      fetch: async () => {
        throw new TypeError("Failed to fetch");
      },
    });
    const err = await client.getSession().catch((e: unknown) => e);
    expect(isNetworkError(err)).toBe(true);
    expect((err as Error).cause).toBeInstanceOf(TypeError);
  });

  test("aborts reject with the abort reason, not a network error", async () => {
    const m = mockFetch({ "GET /auth/me": json(200, ME) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const controller = new AbortController();
    controller.abort(new DOMException("stop", "AbortError"));
    const err = await client.getSession({ signal: controller.signal }).catch((e: unknown) => e);
    expect(isNetworkError(err)).toBe(false);
    expect((err as Error).name).toBe("AbortError");
  });
});

describe("disabled features", () => {
  test("503 *_disabled maps to the feature", async () => {
    const m = mockFetch({ "POST /auth/login": apiError(503, "sign_in_method_disabled") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const err = await client.signIn.email({ email: "a", password: "b" }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(GoAuthFeatureDisabledError);
    expect(isFeatureDisabled(err, "signInMethod")).toBe(true);
  });

  test("an unmounted feature route (404 route_not_found) is a disabled feature", async () => {
    const m = mockFetch({ "GET /auth/orgs": apiError(404, "route_not_found") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const err = await client.orgs.list().catch((e: unknown) => e);
    expect(isFeatureDisabled(err, "organizations")).toBe(true);
    expect(err).toMatchObject({ code: "route_not_found", status: 404 });
    expect((err as Error).message).toContain("WithOrganizations");
  });

  test("a plain-text 404 (no JSONErrors wrapper) on a feature route is a disabled feature", async () => {
    const m = mockFetch({ "GET /auth/access": new Response("404 page not found", { status: 404 }) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const err = await client.access.get().catch((e: unknown) => e);
    expect(isFeatureDisabled(err, "appPermissions")).toBe(true);
  });

  test("405 on a feature route is a disabled feature", async () => {
    const m = mockFetch({ "DELETE /auth/orgs/active": apiError(405, "method_not_allowed") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await expect(client.orgs.clearActive()).rejects.toBeInstanceOf(GoAuthFeatureDisabledError);
  });

  test("a resource 404 on a feature route is not", async () => {
    const m = mockFetch({ "GET /auth/orgs/o1": apiError(404, "org_not_found") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const err = await client.orgs.get({ orgId: "o1" }).catch((e: unknown) => e);
    expect(isFeatureDisabled(err)).toBe(false);
    expect(isGoAuthError(err, "org_not_found")).toBe(true);
  });

  test("route_not_found on a core route is a wiring problem, not a feature", async () => {
    const m = mockFetch({ "GET /auth/me": apiError(404, "route_not_found") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const err = await client.getSession().catch((e: unknown) => e);
    expect(isFeatureDisabled(err)).toBe(false);
    expect(err).toMatchObject({ code: "route_not_found" });
  });
});

describe("timeouts", () => {
  // Like fetch, never answers until aborted.
  const hang = (_url: string, init: RequestInit) =>
    new Promise<Response>((_resolve, reject) => {
      if (init.signal?.aborted) reject(init.signal.reason);
      init.signal?.addEventListener("abort", () => reject(init.signal?.reason));
    });

  test("a server that never answers fails as a network error", async () => {
    const client = createGoAuthClient({
      baseUrl: "",
      timeout: 20,
      fetch: hang,
    });
    const err = await client.getSession().catch((e: unknown) => e);
    expect(isNetworkError(err)).toBe(true);
    expect((err as Error).message).toMatch(/did not answer within 0\.02s \(GET \/auth\/me\)/);
    // Told apart from an unreachable server: it may still be starting.
    expect((err as GoAuthNetworkError).timedOut).toBe(true);
    expect(errorMessage(err)).toBe("The server is taking too long to answer. Try again in a moment.");
    expect(errorMessage(err, { timeout: "Still starting" })).toBe("Still starting");
    expect(errorMessage(new GoAuthNetworkError("down"))).toMatch(/Can't reach the server/);
  });

  test("the caller's own abort is still an abort", async () => {
    const controller = new AbortController();
    const client = createGoAuthClient({
      baseUrl: "",
      timeout: 1_000,
      fetch: hang,
    });
    const pending = client.getSession({ signal: controller.signal }).catch((e: unknown) => e);
    controller.abort(new DOMException("stop", "AbortError"));
    const err = await pending;
    expect(isNetworkError(err)).toBe(false);
    expect((err as Error).name).toBe("AbortError");
  });

  test("timeout: 0 sends no deadline", async () => {
    const m = mockFetch({ "GET /auth/me": json(200, ME) });
    const signals: (AbortSignal | undefined)[] = [];
    const client = createGoAuthClient({
      baseUrl: "",
      timeout: 0,
      fetch: (url, init) => {
        signals.push(init.signal ?? undefined);
        return m.fetch(url, init);
      },
    });
    await client.getSession();
    expect(signals).toEqual([undefined]);
  });
});

describe("request() to another origin", () => {
  test("carries none of go-auth's credentials", async () => {
    const m = mockFetch({
      "POST /auth/forgot-password": json(200, { message: "ok" }),
      "POST /upload": json(200, {}, { "X-CSRF-Token": "from-elsewhere" }),
    });
    const inits: RequestInit[] = [];
    const admin = createGoAuthAdminClient({
      baseUrl: "https://api.example.com",
      origin: "https://app.example.com",
      cookies: { get: () => "goauth_admin_session=secret" },
      fetch: (url, init) => {
        inits.push(init);
        return m.fetch(url, init);
      },
    });
    await admin.request({ method: "POST", path: "https://files.example.net/upload", body: {} });
    const [upload] = m.requests;
    expect(upload?.url).toBe("https://files.example.net/upload");
    for (const header of ["X-CSRF-Token", "X-GoAuth-Session", "Cookie", "Origin"]) expect(upload?.headers.get(header)).toBeNull();
    expect(inits[0]?.credentials).toBe("same-origin");
    expect(m.csrfBootstraps()).toBe(0);

    // Its CSRF header is not taken as go-auth's.
    await admin.request({ method: "POST", path: "/auth/forgot-password", body: { email: "a@example.com" } });
    expect(m.requests.at(-1)?.headers.get("X-CSRF-Token")).toBe("csrf-1");
    expect(m.requests.at(-1)?.headers.get("Cookie")).toBe("goauth_admin_session=secret");
  });

  test.each(["//evil.example/x", "/\\evil.example/x", " //evil.example/x"])(
    "a path that leaves the page's origin (%j) gets no credentials, even with baseUrl \"/\"",
    async (path) => {
      vi.stubGlobal("location", { href: "https://app.example.com/dashboard", origin: "https://app.example.com" });
      const inits: RequestInit[] = [];
      const client = createGoAuthAdminClient({
        baseUrl: "/",
        fetch: async (_url, init) => {
          inits.push(init);
          return json(200, {});
        },
      });
      await client.request({ method: "POST", path, body: {} });
      expect(inits).toHaveLength(1); // no CSRF bootstrap
      const headers = new Headers(inits[0]?.headers);
      for (const header of ["X-CSRF-Token", "X-GoAuth-Session"]) expect(headers.get(header)).toBeNull();
      expect(inits[0]?.credentials).toBe("same-origin");
      vi.unstubAllGlobals();
    },
  );

  test("a relative path on the page's origin still gets them", async () => {
    vi.stubGlobal("location", { href: "https://app.example.com/dashboard", origin: "https://app.example.com" });
    const m = mockFetch({ "POST /projects": json(200, {}) });
    const client = createGoAuthAdminClient({ baseUrl: "/", fetch: m.fetch });
    await client.request({ method: "POST", path: "/projects", body: {} });
    expect(m.requests.at(-1)?.headers.get("X-CSRF-Token")).toBe("csrf-1");
    expect(m.requests.at(-1)?.headers.get("X-GoAuth-Session")).toBe("admin");
    vi.unstubAllGlobals();
  });
});

describe("a path baseUrl outside a browser", () => {
  test("fails with a configuration error, not a network error", async () => {
    const client = createGoAuthClient({ baseUrl: "/api" });
    const err = await client.getSession().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(TypeError);
    expect(String((err as Error).message)).toMatch(/baseUrl "\/api" is a path, which only works in a browser/);
    expect(isNetworkError(err)).toBe(false);
    // The store records it like any failed load.
    await expect(client.store.init()).resolves.toMatchObject({ status: "signedOut", error: { name: "TypeError" } });
  });

  test("a custom fetch may resolve paths itself, so it is left alone", async () => {
    const m = mockFetch({ "GET /auth/me": json(200, { step: "authenticated" }) });
    const client = createGoAuthClient({ baseUrl: "/api", fetch: m.fetch });
    await client.getSession().catch(() => {});
    expect(m.requests.at(-1)?.url).toBe("/api/auth/me");
  });
});
