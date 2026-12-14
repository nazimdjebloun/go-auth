import { describe, expect, test } from "vitest";
import { createGoAuthClient, isGoAuthError } from "../../src/index.js";
import { apiError, json, meResponse, mockFetch, signedIn, signedOut, testOrganization, testUser } from "../../src/testing.js";

describe("@go-auth/client/testing", () => {
  test("a client talks to it like to go-auth: routes below baseUrl, CSRF answered for writes", async () => {
    const backend = mockFetch({
      baseUrl: "/api",
      routes: {
        "GET /auth/orgs": json(200, { orgs: [testOrganization()], limit: 100, offset: 0 }),
        "post /auth/orgs": json(201, testOrganization({ id: "org-2", name: "Globex", slug: "globex" })),
      },
    });
    const goAuth = createGoAuthClient({ baseUrl: "/api", fetch: backend.fetch, initialState: signedIn() });
    expect(goAuth.store.getSnapshot().status).toBe("signedIn");
    expect((await goAuth.orgs.list()).orgs[0]?.name).toBe("Acme");
    expect((await goAuth.orgs.create({ name: "Globex", slug: "globex" })).id).toBe("org-2");
    expect(backend.calls().map((r) => `${r.method} ${r.path}`)).toEqual(["GET /auth/orgs", "POST /auth/orgs"]);
    expect(backend.calls()[1]?.body).toEqual({ name: "Globex", slug: "globex" });
    expect(backend.calls()[1]?.headers.get("X-CSRF-Token")).toBe("csrf-1");
    expect(backend.csrfBootstraps()).toBe(1);
    expect(backend.unmatched()).toEqual([]);
  });

  test("a request without a route is a GoAuthError that names it, and is recorded", async () => {
    const backend = mockFetch();
    const goAuth = createGoAuthClient({ baseUrl: "", fetch: backend.fetch });
    const err = await goAuth.sessions.list().catch((e: unknown) => e);
    expect(isGoAuthError(err, "mock_unhandled")).toBe(true);
    expect((err as Error).message).toBe("mockFetch has no reply for GET /auth/sessions");
    expect(backend.unmatched().map((r) => r.path)).toEqual(["/auth/sessions"]);
  });

  test("replies in order, repeating the last; on() adds routes later; an absolute baseUrl works", async () => {
    const backend = mockFetch({ baseUrl: "https://auth.example.com", routes: { "GET /auth/me": [apiError(401, "unauthorized"), json(200, meResponse())] } });
    const goAuth = createGoAuthClient({ baseUrl: "https://auth.example.com", fetch: backend.fetch });
    expect((await goAuth.store.init()).status).toBe("signedOut");
    expect((await goAuth.store.reload()).status).toBe("signedIn");
    expect((await goAuth.store.reload()).status).toBe("signedIn");
    backend.on("GET /auth/me", apiError(401, "session_expired"));
    expect((await goAuth.store.reload()).status).toBe("signedOut");
  });

  test("fixtures fit together", () => {
    const user = testUser({ id: "u9", name: "Grace" });
    expect(signedIn(user)).toMatchObject({ user: { id: "u9", hasPassword: true }, session: { userId: "u9" } });
    expect(meResponse(user)).toMatchObject({ step: "authenticated", user: { id: "u9" }, session: { userId: "u9" } });
    expect(signedOut()).toEqual({ user: null });
  });
});
