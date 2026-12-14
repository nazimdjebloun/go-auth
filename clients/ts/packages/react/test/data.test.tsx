import * as React from "react";
import { act, cleanup, render, screen } from "@testing-library/react";
import { hydrateRoot } from "react-dom/client";
import { renderToString } from "react-dom/server";
import { afterEach, describe, expect, test, vi } from "vitest";
import type { CurrentUser, FetchLike, Organization, User } from "@go-auth/client";
import { goAuthQueries, prefetch, type PrefetchedData } from "@go-auth/client/resources";
import { Can, createGoAuthClient, GoAuthData, GoAuthProvider, useOrganizations } from "../src/index.js";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const USER = {
  id: "u1", email: "ada@example.com", name: "Ada", role: "user", isVerified: true, isBanned: false, twoFactorEnabled: false,
  orgOwnerCount: 0, createdAt: "2026-01-01T00:00:00Z", updatedAt: "2026-01-01T00:00:00Z", hasPassword: true,
} as CurrentUser<User>;
const SESSION = { id: "s1", userId: "u1", isRevoked: false, expiresAt: "2026-02-01T00:00:00Z", createdAt: "2026-01-01T00:00:00Z" };
const org = (id: string, name: string) => ({ id, name, slug: id, memberCount: 1 }) as unknown as Organization;
const ACCESS = { role: { id: "r1", orgId: "o1", name: "Member" }, isFullAccess: false, permissionKeys: ["projects.read"] };

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

/** A go-auth stand-in: the org list it serves changes with `orgs`. */
function backend() {
  const orgs = [org("o1", "Acme")];
  const calls: string[] = [];
  const fetch: FetchLike = async (input, init) => {
    const url = new URL(input, "http://test.local");
    const key = `${init.method ?? "GET"} ${url.pathname}`;
    calls.push(key);
    if (key === "GET /auth/csrf-token") return json(200, { token: "t" });
    if (key === "GET /auth/me") return json(200, { step: "authenticated", user: USER, session: SESSION, hasPassword: true });
    if (key === "GET /auth/orgs") return json(200, { orgs, limit: 100, offset: 0 });
    if (key === "GET /auth/orgs/count") return json(200, { count: orgs.length });
    if (key === "GET /auth/orgs/o1/access") return json(200, ACCESS);
    if (key === "POST /auth/orgs") {
      const body = JSON.parse(String(init.body)) as { name: string; slug: string };
      orgs.push(org(body.slug, body.name));
      return json(201, orgs.at(-1));
    }
    if (key === "POST /auth/logout") return json(200, { step: "sign_in", message: "bye" });
    if (key === "POST /auth/login") {
      // Another account, with other organizations.
      orgs.splice(0, orgs.length, org("o9", "Umbrella"));
      return json(200, { step: "authenticated", user: { ...USER, id: "u2", name: "Bea" }, session: { ...SESSION, userId: "u2" } });
    }
    throw new Error(`unexpected ${key}`);
  };
  return { fetch, orgs, calls, count: (key: string) => calls.filter((c) => c === key).length };
}

/** What a server component would pass: `prefetch` with a server-side client, through JSON. */
async function serverData(be: ReturnType<typeof backend>): Promise<PrefetchedData> {
  const server = createGoAuthClient({ baseUrl: "http://go-auth.test", fetch: be.fetch, crossTab: false });
  const data = await prefetch(server, [goAuthQueries.orgs(), goAuthQueries.orgAccess("o1")]);
  be.calls.length = 0;
  return JSON.parse(JSON.stringify(data)) as PrefetchedData;
}

function OrgList() {
  const { data, total, isLoading } = useOrganizations();
  if (isLoading) return <p>loading orgs</p>;
  return <p>{`orgs: ${data?.map((o) => o.name).join(", ")} (${total})`}</p>;
}

function Page({ client, data }: { client: ReturnType<typeof createGoAuthClient>; data: PrefetchedData }) {
  return (
    <GoAuthProvider client={client} initialState={{ user: USER, session: SESSION }}>
      <GoAuthData data={data}>
        <OrgList />
        <Can orgId="o1" permission="projects.read" fallback={<p>no access</p>}>
          <p>can read projects</p>
        </Can>
      </GoAuthData>
    </GoAuthProvider>
  );
}

describe("<GoAuthData>", () => {
  test("the server render shows the prefetched data, and access checks work on it", async () => {
    const be = backend();
    const data = await serverData(be);
    const client = createGoAuthClient({ baseUrl: "http://go-auth.test", fetch: be.fetch, crossTab: false });
    const html = renderToString(<Page client={client} data={data} />);
    expect(html).toContain("orgs: Acme (1)");
    expect(html).toContain("can read projects");
    expect(be.calls).toEqual([]);
  });

  test("hydration matches the server render, and the browser loads nothing again", async () => {
    const be = backend();
    const data = await serverData(be);
    const client = createGoAuthClient({ baseUrl: "", fetch: be.fetch, crossTab: false });
    const container = document.createElement("div");
    container.innerHTML = renderToString(<Page client={client} data={data} />);
    document.body.appendChild(container);
    const mismatches: unknown[] = [];
    await act(async () => {
      hydrateRoot(container, <Page client={client} data={data} />, { onRecoverableError: (err) => void mismatches.push(err) });
    });
    await act(async () => new Promise((resolve) => setTimeout(resolve, 20)));
    expect(mismatches).toEqual([]);
    expect(container.textContent).toContain("orgs: Acme (1)");
    expect(container.textContent).toContain("can read projects");
    expect(be.count("GET /auth/orgs")).toBe(0);
    expect(be.count("GET /auth/orgs/count")).toBe(0);
    expect(be.count("GET /auth/orgs/o1/access")).toBe(0);
    container.remove();
  });

  test("a write reloads seeded data, like loaded data", async () => {
    const be = backend();
    const data = await serverData(be);
    const client = createGoAuthClient({ baseUrl: "", fetch: be.fetch, crossTab: false });
    render(<Page client={client} data={data} />);
    expect(screen.getByText("orgs: Acme (1)")).toBeTruthy();
    await act(async () => void (await client.orgs.create({ name: "Globex", slug: "globex" })));
    expect(await screen.findByText("orgs: Acme, Globex (2)")).toBeTruthy();
    expect(be.count("GET /auth/orgs")).toBe(1);
  });

  test("newer server data (a refresh after a server action) replaces what the browser shows", async () => {
    const be = backend();
    const data = await serverData(be);
    const client = createGoAuthClient({ baseUrl: "", fetch: be.fetch, crossTab: false });
    const view = render(<Page client={client} data={data} />);
    be.orgs.push(org("o2", "Initech"));
    const refreshed = await serverData(be);
    view.rerender(<Page client={client} data={refreshed} />);
    expect(await screen.findByText("orgs: Acme, Initech (2)")).toBeTruthy();
    expect(be.count("GET /auth/orgs")).toBe(0);
  });

  test("after another account signs in, the previous session's data is not shown, even when the page renders again", async () => {
    const be = backend();
    const data = await serverData(be);
    const client = createGoAuthClient({ baseUrl: "", fetch: be.fetch, crossTab: false });
    const view = render(<Page client={client} data={data} />);
    expect(screen.getByText("orgs: Acme (1)")).toBeTruthy();
    await act(async () => void (await client.signOut()));
    await act(async () => void (await client.signIn.email({ email: "bea@example.com", password: "pw" })));
    // The same data again: it was loaded for the previous session.
    view.rerender(<Page client={client} data={data} />);
    expect(screen.queryByText(/orgs: Acme/)).toBeNull();
    expect(await screen.findByText("orgs: Umbrella (1)")).toBeTruthy();
    expect(be.count("GET /auth/orgs")).toBe(1);
  });

  test("hooks without a matching entry load as usual", async () => {
    const be = backend();
    const client = createGoAuthClient({ baseUrl: "", fetch: be.fetch, crossTab: false });
    render(<Page client={client} data={[]} />);
    expect(screen.getByText("loading orgs")).toBeTruthy();
    expect(await screen.findByText("orgs: Acme (1)")).toBeTruthy();
    expect(be.count("GET /auth/orgs")).toBe(1);
  });
});
