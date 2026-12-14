import { afterEach, describe, expect, test, vi } from "vitest";
import { createGoAuthAdminClient } from "../../src/admin.js";
import { createGoAuthClient, GoAuthNetworkError, isGoAuthError, type GoAuthConfig, type RequestErrorEvent } from "../../src/index.js";
import { changesOf } from "../../src/resources/index.js";
import { signedIn } from "../../src/testing.js";
import { apiError, json, mockFetch } from "./mock.js";

afterEach(() => {
  vi.unstubAllGlobals();
});

/** A fetch that records each call's URL and init (CSRF bootstraps apart), answering with `reply`. */
function recording(reply: (url: string, init: RequestInit) => Response | Promise<Response> = () => json(200, {})) {
  const calls: { url: string; init: RequestInit; headers: Headers }[] = [];
  let bootstraps = 0;
  const fetch = async (url: string, init: RequestInit) => {
    if (url.endsWith("/auth/csrf-token")) return json(200, { token: `token-${++bootstraps}` });
    calls.push({ url, init, headers: new Headers(init.headers) });
    return reply(url, init);
  };
  return { fetch, calls, bootstraps: () => bootstraps };
}

function errorsOf(client: { events: { on(event: "requestError", listener: (e: RequestErrorEvent) => void): () => void } }) {
  const errors: RequestErrorEvent[] = [];
  client.events.on("requestError", (e) => errors.push(e));
  return errors;
}

describe("goAuth.fetch", () => {
  test("sends a FormData body as is, with the CSRF token, and returns the response unread", async () => {
    const m = mockFetch({ "POST /avatar": json(200, { url: "/a.png" }) });
    const client = createGoAuthClient({ baseUrl: "/api", fetch: m.fetch });
    const form = new FormData();
    form.append("file", new Blob(["png"]), "a.png");

    const res = await client.fetch("/api/avatar", { method: "POST", body: form });

    expect(res.bodyUsed).toBe(false);
    await expect(res.json()).resolves.toEqual({ url: "/a.png" });
    const [call] = m.calls();
    expect(call?.body).toBe(form);
    // fetch sets the multipart boundary itself; the SDK must not set JSON.
    expect(call?.headers.get("Content-Type")).toBeNull();
    expect(call?.headers.get("Accept")).toBeNull();
    expect(call?.headers.get("X-CSRF-Token")).toBe("csrf-1");
  });

  test("a read sends no CSRF token and starts no bootstrap", async () => {
    const m = mockFetch({ "GET /reports.csv": new Response("a,b\n1,2\n", { headers: { "Content-Type": "text/csv" } }) });
    const client = createGoAuthClient({ baseUrl: "/api", fetch: m.fetch });
    const res = await client.fetch("/api/reports.csv");
    await expect(res.text()).resolves.toBe("a,b\n1,2\n");
    expect(m.csrfBootstraps()).toBe(0);
    expect(m.calls()[0]?.headers.get("X-CSRF-Token")).toBeNull();
  });

  test("an error status resolves; a go-auth error is reported and a lost session signs the store out", async () => {
    const m = mockFetch({
      "GET /projects": apiError(401, "session_expired"),
      "GET /auth/me": apiError(401, "session_expired"),
      "GET /missing": new Response("not found", { status: 404 }),
    });
    const client = createGoAuthClient({ baseUrl: "/api", fetch: m.fetch, initialState: signedIn() });
    const errors = errorsOf(client);

    const res = await client.fetch("/api/projects");
    expect(res.status).toBe(401);
    await expect(res.json()).resolves.toMatchObject({ error: "session_expired" });
    expect(errors.map((e) => (isGoAuthError(e.error) ? e.error.code : e.error.name))).toEqual(["session_expired"]);
    await vi.waitFor(() => expect(client.store.getSnapshot().status).toBe("signedOut"));

    // Not go-auth's error shape: the app's business, not reported.
    const missing = await client.fetch("/api/missing");
    expect(missing.status).toBe(404);
    expect(errors).toHaveLength(2); // the /auth/me reload's, nothing for /missing
  });

  test("a rejected CSRF token is renewed and the request sent again", async () => {
    const m = mockFetch({ "POST /import": [apiError(403, "csrf_token_invalid"), json(200, { imported: 2 })] });
    const client = createGoAuthClient({ baseUrl: "/api", fetch: m.fetch });
    const errors = errorsOf(client);
    const res = await client.fetch("/api/import", { method: "POST", body: "a,b\n1,2\n" });
    expect(res.status).toBe(200);
    expect(m.calls().map((c) => [c.headers.get("X-CSRF-Token"), c.body])).toEqual([
      ["csrf-1", "a,b\n1,2\n"],
      ["csrf-2", "a,b\n1,2\n"],
    ]);
    expect(errors).toEqual([]);
  });

  test("a stream body is sent once: its CSRF rejection comes back as the response", async () => {
    const m = mockFetch({ "POST /upload": apiError(403, "csrf_token_invalid") });
    const client = createGoAuthClient({ baseUrl: "/api", fetch: m.fetch });
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("chunk"));
        controller.close();
      },
    });
    const res = await client.fetch("/api/upload", { method: "POST", body, duplex: "half" } as RequestInit);
    expect(res.status).toBe(403);
    expect(m.calls()).toHaveLength(1);
  });

  test("a Request (openapi-fetch, ky) gives its method, headers and body", async () => {
    const r = recording();
    const client = createGoAuthClient({ baseUrl: "https://api.example.com", fetch: r.fetch });
    const request = new Request("https://api.example.com/items", {
      method: "PATCH",
      headers: { "Content-Type": "application/json", "X-Trace": "t1" },
      body: JSON.stringify({ done: true }),
    });

    await client.fetch(request);

    const call = r.calls.at(-1)!;
    expect(call.url).toBe("https://api.example.com/items");
    expect(call.init.method).toBe("PATCH");
    expect(call.headers.get("X-Trace")).toBe("t1");
    expect(call.headers.get("Content-Type")).toBe("application/json");
    expect(call.headers.get("X-CSRF-Token")).toBe("token-1");
    expect(call.init.credentials).toBe("include");
    await expect(new Response(call.init.body).text()).resolves.toBe('{"done":true}');
  });

  test("init overrides the Request's fields, as fetch does", async () => {
    const r = recording();
    const client = createGoAuthClient({ baseUrl: "https://api.example.com", fetch: r.fetch });
    const request = new Request("https://api.example.com/items", { headers: { "X-From": "request" } });
    await client.fetch(request, { headers: { "X-From": "init" } });
    expect(r.calls[0]?.headers.get("X-From")).toBe("init");
  });

  test("a URL object works", async () => {
    const m = mockFetch({ "GET /items": json(200, []) });
    const client = createGoAuthClient({ baseUrl: "https://api.example.com", fetch: m.fetch });
    await client.fetch(new URL("https://api.example.com/items"));
    expect(m.calls()[0]?.url).toBe("https://api.example.com/items");
  });

  test("another origin is a plain fetch", async () => {
    const r = recording();
    const client = createGoAuthClient({
      baseUrl: "https://api.example.com",
      origin: "https://app.example.com",
      cookies: { get: () => "goauth_session=secret; _csrf=tok", set: () => {} },
      fetch: r.fetch,
    });
    await client.fetch("https://files.example.net/upload", { method: "POST", body: "x" });
    const [call] = r.calls;
    expect(r.bootstraps()).toBe(0);
    for (const header of ["X-CSRF-Token", "Cookie", "Origin"]) expect(call?.headers.get(header)).toBeNull();
    expect(call?.init.credentials).toBe("same-origin");

    // A Request's own credentials still apply off go-auth's origin.
    await client.fetch(new Request("https://files.example.net/a", { credentials: "include" }));
    expect(r.calls[1]?.init.credentials).toBe("include");
  });

  test("in a browser, a path is the page's origin, which is not go-auth's when baseUrl is absolute", async () => {
    vi.stubGlobal("location", { href: "https://app.example.com/dashboard", origin: "https://app.example.com" });
    const r = recording();
    const client = createGoAuthClient({ baseUrl: "https://api.example.com", fetch: r.fetch });
    await client.fetch("/local", { method: "POST" });
    expect(r.bootstraps()).toBe(0);
    expect(r.calls[0]?.headers.get("X-CSRF-Token")).toBeNull();
    expect(r.calls[0]?.init.credentials).toBe("same-origin");
  });

  test("the admin client's fetch carries the admin session context", async () => {
    const m = mockFetch({ "GET /reports": json(200, {}) });
    const admin = createGoAuthAdminClient({ baseUrl: "/api", fetch: m.fetch });
    await admin.fetch("/api/reports");
    expect(m.calls()[0]?.headers.get("X-GoAuth-Session")).toBe("admin");
  });

  test("a network failure rejects with fetch's own error, and is reported", async () => {
    const failure = new TypeError("Failed to fetch");
    const client = createGoAuthClient({
      baseUrl: "/api",
      fetch: async () => {
        throw failure;
      },
    });
    const errors = errorsOf(client);
    await expect(client.fetch("/api/projects")).rejects.toBe(failure);
    expect(errors[0]?.error).toBeInstanceOf(GoAuthNetworkError);
  });

  test("an abort rejects with the abort reason", async () => {
    const client = createGoAuthClient({ baseUrl: "/api", fetch: mockFetch().fetch });
    const controller = new AbortController();
    controller.abort(new DOMException("stop", "AbortError"));
    await expect(client.fetch("/api/projects", { signal: controller.signal })).rejects.toMatchObject({ name: "AbortError" });
  });

  test("a relative URL outside a browser, with the global fetch, fails clearly", async () => {
    const client = createGoAuthClient({ baseUrl: "https://api.example.com" });
    await expect(client.fetch("/projects")).rejects.toThrow(/relative URL only resolves in a browser/);
  });

  test("works detached, as libraries call it", async () => {
    const m = mockFetch({ "GET /items": json(200, []) });
    const { fetch } = createGoAuthClient({ baseUrl: "/api", fetch: m.fetch });
    await expect(fetch("/api/items")).resolves.toMatchObject({ status: 200 });
  });
});

describe("the CSRF token from forwarded cookies", () => {
  const CONFIG: GoAuthConfig = {
    features: {
      registration: true,
      invites: true,
      oauth: true,
      organizations: true,
      emailChange: true,
      appPermissions: true,
      appPermissionManagement: true,
      orgPermissions: true,
      orgPermissionManagement: true,
    },
    authentication: {
      emailPassword: true,
      oauth: false,
      oauthProviders: [],
      publicRegistration: true,
      inviteSignup: true,
      requireEmailVerification: false,
      requireEmail2FA: false,
    },
    cookies: {
      session: "goauth_session",
      refresh: "goauth_refresh",
      adminSession: "goauth_admin_session",
      adminRefresh: "goauth_admin_refresh",
      csrf: "shop_csrf",
      adminCsrf: "shop_admin_csrf",
    },
    appPermissions: [],
    orgPermissions: [],
  };

  test("a server-side client sends the forwarded cookie as the token, without a bootstrap", async () => {
    const m = mockFetch({ "POST /auth/forgot-password": json(200, { message: "ok" }) });
    const client = createGoAuthClient({
      baseUrl: "https://api.example.com",
      cookies: { get: () => "goauth_session=s1; _csrf=from-cookie", set: () => {} },
      fetch: m.fetch,
    });
    await client.password.forgot({ email: "a@example.com" });
    await client.password.forgot({ email: "b@example.com" });
    expect(m.csrfBootstraps()).toBe(0);
    for (const call of m.calls()) expect(call.headers.get("X-CSRF-Token")).toBe("from-cookie");
  });

  test("uses the generated config's cookie names", async () => {
    const m = mockFetch({
      "POST /auth/forgot-password": json(200, { message: "ok" }),
      "POST /auth/admin/forgot-password": json(200, { message: "ok" }),
    });
    const cookies = { get: () => "_csrf=other-app; shop_csrf=app-token; shop_admin_csrf=admin-token", set: () => {} };
    const client = createGoAuthClient({ baseUrl: "https://api.example.com", config: CONFIG, cookies, fetch: m.fetch });
    await client.password.forgot({ email: "a@example.com" });
    expect(m.calls()[0]?.headers.get("X-CSRF-Token")).toBe("app-token");

    const admin = createGoAuthAdminClient({ baseUrl: "https://api.example.com", config: CONFIG, cookies, fetch: m.fetch });
    await admin.request({ method: "POST", path: "/auth/forgot-password", body: {} });
    expect(m.calls().at(-1)?.headers.get("X-CSRF-Token")).toBe("admin-token");
    expect(m.csrfBootstraps()).toBe(0);
  });

  test("the admin client reads the admin cookie by default", async () => {
    const m = mockFetch({ "POST /auth/forgot-password": json(200, { message: "ok" }) });
    const admin = createGoAuthAdminClient({
      baseUrl: "https://api.example.com",
      cookies: { get: () => "_csrf=app-token; _goauth_admin_csrf=admin-token", set: () => {} },
      fetch: m.fetch,
    });
    await admin.request({ method: "POST", path: "/auth/forgot-password", body: {} });
    expect(m.calls()[0]?.headers.get("X-CSRF-Token")).toBe("admin-token");
  });

  test("a stale cookie fails once, then the client bootstraps a token and retries", async () => {
    const m = mockFetch({ "POST /auth/forgot-password": [apiError(403, "csrf_token_invalid"), json(200, { message: "ok" })] });
    const client = createGoAuthClient({
      baseUrl: "https://api.example.com",
      cookies: { get: () => "_csrf=stale", set: () => {} },
      fetch: m.fetch,
    });
    const errors = errorsOf(client);
    await expect(client.password.forgot({ email: "a@example.com" })).resolves.toEqual({ message: "ok" });
    expect(m.calls().map((c) => c.headers.get("X-CSRF-Token"))).toEqual(["stale", "csrf-1"]);
    expect(m.csrfBootstraps()).toBe(1);
    expect(errors).toEqual([]);
  });

  test("goAuth.fetch uses it too", async () => {
    const m = mockFetch({ "POST /auth/projects": json(200, {}) });
    const client = createGoAuthClient({
      baseUrl: "https://api.example.com",
      cookies: { get: () => "_csrf=from-cookie", set: () => {} },
      fetch: m.fetch,
    });
    await client.fetch("https://api.example.com/auth/projects", { method: "POST", body: "{}" });
    expect(m.calls()[0]?.headers.get("X-CSRF-Token")).toBe("from-cookie");
    expect(m.csrfBootstraps()).toBe(0);
  });

  test("without the cookie, the client bootstraps as before", async () => {
    const m = mockFetch({ "POST /auth/forgot-password": json(200, { message: "ok" }) });
    const client = createGoAuthClient({
      baseUrl: "https://api.example.com",
      cookies: { get: () => "goauth_session=s1", set: () => {} },
      fetch: m.fetch,
    });
    await client.password.forgot({ email: "a@example.com" });
    expect(m.csrfBootstraps()).toBe(1);
    expect(m.calls()[0]?.headers.get("X-CSRF-Token")).toBe("csrf-1");
  });
});

describe("request({ changes })", () => {
  test("emits changed with the keys after the request succeeds", async () => {
    const m = mockFetch({ "POST /join": json(200, {}) });
    const client = createGoAuthClient({ baseUrl: "/api", fetch: m.fetch });
    const events: unknown[] = [];
    client.events.on("changed", (e) => events.push(e));
    await client.request({ method: "POST", path: "/join", body: { code: "x" }, changes: [["orgs"], ["org", "o1"]] });
    expect(events).toEqual([{ endpoint: "request", input: { method: "POST", path: "/join" }, changes: [["orgs"], ["org", "o1"]] }]);
    // `changes` is the SDK's, not sent.
    expect(m.calls()[0]?.body).toEqual({ code: "x" });
  });

  test("a failed request changed nothing, unless its revision was stale", async () => {
    const m = mockFetch({
      "POST /join": apiError(400, "invalid_code"),
      "PUT /projects/p1": apiError(412, "revision_mismatch"),
    });
    const client = createGoAuthClient({ baseUrl: "/api", fetch: m.fetch });
    const events: unknown[] = [];
    client.events.on("changed", (e) => events.push(e));
    await expect(client.request({ method: "POST", path: "/join", changes: [["orgs"]] })).rejects.toMatchObject({ code: "invalid_code" });
    expect(events).toEqual([]);
    await expect(
      client.request({ method: "PUT", path: "/projects/p1", revision: 2, body: {}, changes: [["org", "o1"]] }),
    ).rejects.toMatchObject({ code: "revision_mismatch" });
    expect(events).toHaveLength(1);
  });

  test("without changes, nothing is emitted", async () => {
    const m = mockFetch({ "POST /projects": json(200, {}) });
    const client = createGoAuthClient({ baseUrl: "/api", fetch: m.fetch });
    const events: unknown[] = [];
    client.events.on("changed", (e) => events.push(e));
    await client.request({ method: "POST", path: "/projects", body: {} });
    expect(events).toEqual([]);
  });

  test("the cache reloads exactly the keys given, and marks admin lists stale", () => {
    expect(changesOf({ endpoint: "request", input: {}, changes: [["orgs"]] })).toEqual({ refetch: [["orgs"]], stale: [["admin"]] });
    expect(changesOf({ endpoint: "request", input: {}, changes: [] })).toEqual({ refetch: [], stale: [["admin"]] });
  });
});
