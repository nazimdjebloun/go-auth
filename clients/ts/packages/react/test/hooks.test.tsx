import * as React from "react";
import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, expectTypeOf, test, vi } from "vitest";
import { isGoAuthError, type FetchLike, type GoAuthConfig, type Organization } from "@go-auth/client";
import {
  createGoAuthClient,
  GoAuthProvider,
  useAction,
  useOrganization,
  useOrganizations,
} from "../src/index.js";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const SESSION = { id: "s1", userId: "u1", isRevoked: false, expiresAt: "2026-02-01T00:00:00Z", createdAt: "2026-01-01T00:00:00Z" };
const USER = {
  id: "u1",
  email: "ada@example.com",
  name: "Ada",
  role: "user",
  isVerified: true,
  isBanned: false,
  twoFactorEnabled: false,
  orgOwnerCount: 0,
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-01T00:00:00Z",
};

const org = (id: string, name: string): Organization =>
  ({ id, name, slug: id, memberCount: 1, ownerCount: 1 }) as unknown as Organization;

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

/** A signed-in user's backend with an org list; `failList` makes `GET /auth/orgs` fail. */
function backend(options: { failList?: boolean } = {}) {
  let signedIn = true;
  let failList = options.failList ?? false;
  const orgs = [org("o1", "Acme")];
  const calls: string[] = [];
  const fetch: FetchLike = async (input, init) => {
    const url = new URL(input, "http://test.local");
    const key = `${init.method ?? "GET"} ${url.pathname}`;
    calls.push(key);
    if (key === "GET /auth/csrf-token") return json(200, { token: "t" });
    if (key === "GET /auth/me") {
      return signedIn
        ? json(200, { step: "authenticated", user: USER, session: SESSION, hasPassword: true })
        : json(401, { error: "unauthorized", message: "unauthorized" });
    }
    if (key === "POST /auth/logout") {
      signedIn = false;
      return json(200, { step: "sign_in", message: "Logged out" });
    }
    if (key === "GET /auth/orgs") {
      if (failList) return json(500, { error: "internal_error", message: "boom" });
      return json(200, { orgs, limit: Number(url.searchParams.get("limit")), offset: 0 });
    }
    if (key === "POST /auth/orgs") {
      const body = JSON.parse(String(init.body)) as { name: string; slug: string };
      const created = org(body.slug, body.name);
      orgs.push(created);
      return json(201, created);
    }
    if (key === "GET /auth/orgs/o1") return json(200, orgs[0]);
    if (key === "GET /auth/orgs/count") return json(200, { count: orgs.length });
    if (key === "DELETE /app/projects/x") return json(409, { error: "conflict", message: "Project is in use" });
    throw new Error(`unexpected ${key}`);
  };
  return {
    fetch,
    calls,
    count: (key: string) => calls.filter((c) => c === key).length,
    heal: () => {
      failList = false;
    },
  };
}

function OrgList() {
  const { data, error, isLoading, refetch } = useOrganizations();
  if (isLoading) return <p>loading orgs</p>;
  if (error) return <button onClick={() => void refetch()}>retry</button>;
  return <p>orgs: {data?.map((o) => o.name).join(", ") || "none"}</p>;
}

let goAuth = createGoAuthClient({ baseUrl: "", crossTab: false });

function Actions() {
  return (
    <>
      <button onClick={() => void goAuth.orgs.create({ name: "Globex", slug: "globex" })}>create</button>
      <button onClick={() => void goAuth.signOut()}>sign out</button>
    </>
  );
}

function setup(be: ReturnType<typeof backend>, children: React.ReactNode, onError?: (err: unknown) => void) {
  const client = createGoAuthClient({ baseUrl: "", fetch: be.fetch, crossTab: false });
  goAuth = client;
  render(
    <GoAuthProvider client={client} onError={onError}>
      {children}
    </GoAuthProvider>,
  );
  return client;
}

describe("resource hooks", () => {
  test("components showing the same data share one request", async () => {
    const be = backend();
    setup(
      be,
      <>
        <OrgList />
        <OrgList />
      </>,
    );
    expect(await screen.findAllByText("orgs: Acme")).toHaveLength(2);
    expect(be.count("GET /auth/orgs")).toBe(1);
    expect(be.calls).toContain("GET /auth/orgs");
  });

  test("a list hook returns its total, and a write reloads both", async () => {
    const be = backend();
    function Total() {
      const { data, total } = useOrganizations();
      return <p>{`${data?.length ?? "-"} of ${total ?? "-"}`}</p>;
    }
    setup(
      be,
      <>
        <Total />
        <Actions />
      </>,
    );
    expect(await screen.findByText("1 of 1")).toBeTruthy();
    await act(async () => screen.getByText("create").click());
    expect(await screen.findByText("2 of 2")).toBeTruthy();
    expect(be.count("GET /auth/orgs/count")).toBe(2);
  });

  test("a successful write refetches the data it changed", async () => {
    const be = backend();
    setup(
      be,
      <>
        <OrgList />
        <Actions />
      </>,
    );
    await screen.findByText("orgs: Acme");
    await act(async () => screen.getByText("create").click());
    expect(await screen.findByText("orgs: Acme, Globex")).toBeTruthy();
    expect(be.count("GET /auth/orgs")).toBe(2);
  });

  test("signing out empties the data and stops loading", async () => {
    const be = backend();
    function Shown() {
      const { data, isLoading } = useOrganizations();
      return <p>{isLoading ? "loading" : data ? `has ${data.length}` : "nothing"}</p>;
    }
    setup(
      be,
      <>
        <Shown />
        <Actions />
      </>,
    );
    await screen.findByText("has 1");
    await act(async () => screen.getByText("sign out").click());
    expect(await screen.findByText("nothing")).toBeTruthy();
    expect(be.count("GET /auth/orgs")).toBe(1);
  });

  test("a failed load waits for refetch instead of retrying in a loop", async () => {
    const be = backend({ failList: true });
    setup(be, <OrgList />);
    await screen.findByText("retry");
    await act(async () => new Promise((resolve) => setTimeout(resolve, 20)));
    expect(be.count("GET /auth/orgs")).toBe(1);
    be.heal();
    await act(async () => screen.getByText("retry").click());
    expect(await screen.findByText("orgs: Acme")).toBeTruthy();
    expect(be.count("GET /auth/orgs")).toBe(2);
  });

  test("data shown again after a while shows at once and reloads behind", async () => {
    const be = backend();
    let now = 1_000_000;
    vi.spyOn(Date, "now").mockImplementation(() => now);
    function Toggle() {
      const [shown, setShown] = React.useState(true);
      return (
        <>
          <button onClick={() => setShown((v) => !v)}>toggle</button>
          {shown && <OrgList />}
        </>
      );
    }
    setup(be, <Toggle />);
    expect(await screen.findByText("orgs: Acme")).toBeTruthy();
    await act(async () => screen.getByText("toggle").click());
    await act(async () => screen.getByText("toggle").click());
    expect(be.count("GET /auth/orgs")).toBe(1); // back within seconds: no reload

    await act(async () => screen.getByText("toggle").click());
    now += 10_000;
    await act(async () => screen.getByText("toggle").click());
    expect(screen.getByText("orgs: Acme")).toBeTruthy(); // the old value, not "loading"
    await vi.waitFor(() => expect(be.count("GET /auth/orgs")).toBe(2));
  });

  test("a null id skips loading", async () => {
    const be = backend();
    function One({ id }: { id: string | null }) {
      const { data, isLoading } = useOrganization(id);
      return <p>{isLoading ? "loading" : (data?.name ?? "no org")}</p>;
    }
    const client = setup(be, <One id={null} />);
    expect(await screen.findByText("no org")).toBeTruthy();
    cleanup();
    render(
      <GoAuthProvider client={client}>
        <One id="o1" />
      </GoAuthProvider>,
    );
    expect(await screen.findByText("Acme")).toBeTruthy();
    expect(be.count("GET /auth/orgs/o1")).toBe(1);
  });
});

describe("useAction", () => {
  test("tracks pending, returns the result, and data it changed reloads", async () => {
    const be = backend();
    const results: unknown[] = [];
    function Create() {
      const create = useAction(goAuth.orgs.create);
      return (
        <button
          disabled={create.isPending}
          onClick={async () => results.push(await create.run({ name: "Globex", slug: "globex" }))}
        >
          {create.isPending ? "creating" : "create org"}
        </button>
      );
    }
    setup(
      be,
      <>
        <OrgList />
        <Create />
      </>,
    );
    await screen.findByText("orgs: Acme");
    await act(async () => screen.getByText("create org").click());
    expect(await screen.findByText("orgs: Acme, Globex")).toBeTruthy();
    expect(results).toMatchObject([{ ok: true, data: { name: "Globex" } }]);
  });

  test("a failure lands in error and the provider's onError, without rejecting", async () => {
    const be = backend();
    const seen: unknown[] = [];
    function Remove() {
      const remove = useAction(() => goAuth.request({ method: "DELETE", path: "/app/projects/x" }));
      return (
        <>
          <button onClick={() => void remove.run()}>remove</button>
          <p>{remove.errorMessage ?? "no error"}</p>
        </>
      );
    }
    setup(be, <Remove />, (err) => seen.push(err));
    await act(async () => screen.getByText("remove").click());
    expect(await screen.findByText("Project is in use")).toBeTruthy();
    expect(seen).toHaveLength(1);
    expect(isGoAuthError(seen[0], "conflict")).toBe(true);
  });

  test("the provider's messages word errorMessage", async () => {
    const be = backend();
    const client = createGoAuthClient({ baseUrl: "", fetch: be.fetch, crossTab: false });
    function Remove() {
      const remove = useAction(() => client.request({ method: "DELETE", path: "/app/projects/x" }));
      return (
        <>
          <button onClick={() => void remove.run()}>remove</button>
          <p>{remove.errorMessage ?? "no error"}</p>
        </>
      );
    }
    render(
      <GoAuthProvider client={client} messages={{ conflict: "Ce projet est utilisé." }}>
        <Remove />
      </GoAuthProvider>,
    );
    await act(async () => screen.getByText("remove").click());
    expect(await screen.findByText("Ce projet est utilisé.")).toBeTruthy();
  });

  test("the hook's onError replaces the provider's", async () => {
    const be = backend();
    const provider: unknown[] = [];
    const own: unknown[] = [];
    function Remove() {
      const remove = useAction(() => goAuth.request({ method: "DELETE", path: "/app/projects/x" }), { onError: (e) => own.push(e) });
      return <button onClick={() => void remove.run()}>remove</button>;
    }
    setup(be, <Remove />, (err) => provider.push(err));
    await act(async () => screen.getByText("remove").click());
    expect(own).toHaveLength(1);
    expect(provider).toHaveLength(0);
  });
});

// Compile-time checks: `pnpm typecheck` fails if these stop holding.
function typeChecks() {
  // What `go-auth-client generate` writes for a backend with one org permission.
  const config = {
    features: {
      registration: true,
      invites: false,
      oauth: false,
      organizations: true,
      emailChange: false,
      appPermissions: false,
      appPermissionManagement: false,
      orgPermissions: true,
      orgPermissionManagement: true,
    },
    authentication: {
      emailPassword: true,
      oauth: false,
      oauthProviders: [],
      publicRegistration: true,
      inviteSignup: false,
      requireEmailVerification: false,
      requireEmail2FA: false,
    },
    appPermissions: [],
    orgPermissions: [{ key: "projects.manage", name: "Manage projects", description: "", defaultFor: ["org:admin"] }],
  } as const satisfies GoAuthConfig;
  const typed = createGoAuthClient({ baseUrl: "", config });
  function Typed() {
    const { data: access } = typed.useOrgAccess("o1");
    access?.can("projects.manage");
    // @ts-expect-error not a declared or library key
    access?.can("projects.nope");
    typed.useOrgCan("o1", "projects.manage");
    // @ts-expect-error not a declared or library key
    typed.useOrgCan("o1", "projects.nope");
    const { data: orgs } = useOrganizations();
    expectTypeOf(orgs).toEqualTypeOf<Organization[] | undefined>();

    // useAction takes its types from the method.
    const remove = useAction(typed.orgs.members.remove);
    void remove.run({ orgId: "o1", userId: "u1" });
    // @ts-expect-error userId is required
    void remove.run({ orgId: "o1" });

    // goAuth.Can takes the config's keys.
    void (<typed.Can orgId="o1" permission="projects.manage">x</typed.Can>);
    // @ts-expect-error not a declared or library key
    void (<typed.Can orgId="o1" permission="projects.nope">x</typed.Can>);
    return null;
  }
  void Typed;
}
void typeChecks;
