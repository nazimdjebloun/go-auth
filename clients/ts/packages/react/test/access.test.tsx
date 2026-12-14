import { act, cleanup, render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, expectTypeOf, test } from "vitest";
import { type FetchLike, type GoAuthConfig } from "@go-auth/client";
import {
  Can,
  createGoAuthAdminClient,
  createGoAuthClient,
  GoAuthProvider,
  useAdminUsers,
  useAppRoles,
} from "../src/index.js";

afterEach(cleanup);

const SESSION = { id: "s1", userId: "u1", isRevoked: false, expiresAt: "2026-02-01T00:00:00Z", createdAt: "2026-01-01T00:00:00Z" };
const USER = {
  id: "u1",
  email: "ada@example.com",
  name: "Ada",
  appRoleId: "r-support",
  isVerified: true,
  isBanned: false,
  twoFactorEnabled: false,
  orgOwnerCount: 0,
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-01T00:00:00Z",
};
const role = (keys: string[], revision = 1) => ({
  id: "r-support",
  slug: "support",
  name: "Support",
  description: "",
  isEnabled: true,
  revision,
  permissionKeys: keys,
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-01T00:00:00Z",
});

function json(status: number, body: unknown): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

/** A backend where u1 holds the "support" role; role grants can be replaced through the admin API. */
function backend() {
  let keys = ["goauth.app.users.read"];
  let revision = 1;
  let signedIn = true;
  const calls: string[] = [];
  const access = () => ({ role: role(keys, revision), isFullAccess: false, permissionKeys: keys, assignmentRevision: 1, revision });
  const fetch: FetchLike = async (input, init) => {
    const url = new URL(input, "http://test.local");
    const key = `${init.method ?? "GET"} ${url.pathname}`;
    calls.push(`${key}${url.search}`);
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
    if (key === "GET /auth/access") return json(200, access());
    if (key === "GET /auth/orgs/o1/access") {
      const keys = ["projects.read", "goauth.org.organization.update"];
      return json(200, { role: { id: "or1", orgId: "o1", slug: "member" }, isFullAccess: false, permissionKeys: keys, revision: 1 });
    }
    if (key === "GET /admin/authorization/roles") return json(200, { roles: [role(keys, revision)], limit: 100, offset: 0 });
    if (key === "PUT /admin/authorization/roles/r-support/permissions") {
      keys = (JSON.parse(String(init.body)) as { permissionKeys: string[] }).permissionKeys;
      revision++;
      return json(200, role(keys, revision));
    }
    if (key === "GET /admin/authorization/users/u2/access") return json(200, { ...access(), permissionKeys: [] });
    if (key === "GET /admin/users") {
      if (!keys.includes("goauth.app.users.read")) return json(403, { error: "forbidden", message: "Insufficient permissions" });
      return json(200, { users: [USER], limit: 20, offset: Number(url.searchParams.get("offset") ?? 0) });
    }
    if (key === "GET /admin/users/count") return json(200, { count: 1 });
    throw new Error(`unexpected ${key}`);
  };
  return {
    fetch,
    calls,
    count: (prefix: string) => calls.filter((c) => c.startsWith(prefix)).length,
  };
}

let goAuth = createGoAuthClient({ baseUrl: "", crossTab: false });

function setup(be: ReturnType<typeof backend>, children: ReactNode) {
  const client = createGoAuthClient({ baseUrl: "", fetch: be.fetch, crossTab: false });
  goAuth = client;
  render(<GoAuthProvider client={client}>{children}</GoAuthProvider>);
  return client;
}

function GrantBan() {
  return (
    <>
      <button
        onClick={() =>
          void goAuth.admin.roles.setPermissions({
            role: { id: "r-support", revision: 1 },
            permissionKeys: ["goauth.app.users.read", "goauth.app.users.ban"],
          })
        }
      >
        grant ban
      </button>
      <button onClick={() => void goAuth.signOut()}>sign out</button>
    </>
  );
}

const label = (value: boolean | undefined) => (value === undefined ? "unknown" : String(value));

describe("app access", () => {
  test("useCan answers from the shared access and follows role changes", async () => {
    const be = backend();
    function Checks() {
      const read = goAuth.useCan("goauth.app.users.read");
      const ban = goAuth.useCan("goauth.app.users.ban");
      const either = goAuth.useCan(["goauth.app.users.ban", "goauth.app.users.read"], { any: true });
      const both = goAuth.useCan(["goauth.app.users.ban", "goauth.app.users.read"]);
      return <p>{`read ${label(read)} ban ${label(ban)} any ${label(either)} all ${label(both)}`}</p>;
    }
    setup(
      be,
      <>
        <Checks />
        <GrantBan />
      </>,
    );
    expect(await screen.findByText("read true ban false any true all false")).toBeTruthy();
    expect(be.count("GET /auth/access")).toBe(1);
    await act(async () => screen.getByText("grant ban").click());
    expect(await screen.findByText("read true ban true any true all true")).toBeTruthy();
    expect(be.count("GET /auth/access")).toBe(2);
  });

  test("<Can> shows children, the fallback, or nothing while loading", async () => {
    const be = backend();
    setup(
      be,
      <>
        <Can permission="goauth.app.users.read">
          <p>users link</p>
        </Can>
        <Can permission="goauth.app.users.ban" fallback={<p>no ban</p>}>
          <p>ban button</p>
        </Can>
        <Can orgId="o1" permission="projects.read">
          <p>projects</p>
        </Can>
        <Can orgId={null} permission="projects.read" fallback={<p>never</p>}>
          <p>never</p>
        </Can>
      </>,
    );
    expect(await screen.findByText("users link")).toBeTruthy();
    expect(await screen.findByText("no ban")).toBeTruthy();
    expect(await screen.findByText("projects")).toBeTruthy();
    expect(screen.queryByText("ban button")).toBeNull();
    expect(screen.queryByText("never")).toBeNull();
  });

  test("<Can action> and useCan(method) check what go-auth's route requires", async () => {
    const be = backend();
    function Checks() {
      const list = goAuth.useCan(goAuth.admin.users.list); // goauth.app.users.read: granted
      const ban = goAuth.useCan(goAuth.admin.users.ban); // goauth.app.users.ban: not granted
      const orgs = goAuth.useCan(goAuth.admin.orgs.list); // full access only
      const rename = goAuth.useOrgCan("o1", goAuth.orgs.update); // goauth.org.organization.update
      const remove = goAuth.useOrgCan("o1", goAuth.orgs.delete); // goauth.org.organization.delete
      return <p>{`list ${label(list)} ban ${label(ban)} orgs ${label(orgs)} rename ${label(rename)} delete ${label(remove)}`}</p>;
    }
    setup(
      be,
      <>
        <Checks />
        <Can action={goAuth.admin.users.ban} fallback={<p>no ban action</p>}>
          <p>ban action</p>
        </Can>
        <Can action={goAuth.orgs.update} orgId="o1">
          <p>rename action</p>
        </Can>
      </>,
    );
    expect(await screen.findByText("list true ban false orgs false rename true delete false")).toBeTruthy();
    expect(await screen.findByText("no ban action")).toBeTruthy();
    expect(await screen.findByText("rename action")).toBeTruthy();
    // The same shared access loads, once per scope.
    expect(be.count("GET /auth/access")).toBe(1);
    expect(be.count("GET /auth/orgs/o1/access")).toBe(1);
  });

  test("useOrgCan shares the org access key", async () => {
    const be = backend();
    function Org() {
      return <p>{`org ${label(goAuth.useOrgCan("o1", "projects.read"))}`}</p>;
    }
    setup(
      be,
      <>
        <Org />
        <Can orgId="o1" permission="projects.read">
          <p>shown</p>
        </Can>
      </>,
    );
    expect(await screen.findByText("org true")).toBeTruthy();
    expect(await screen.findByText("shown")).toBeTruthy();
    expect(be.count("GET /auth/orgs/o1/access")).toBe(1);
  });
});

describe("admin hooks", () => {
  test("list params are part of the key; the total is reused across pages; admin writes reload what is shown", async () => {
    const be = backend();
    function Users({ offset }: { offset: number }) {
      const { data, total, error } = useAdminUsers({ limit: 20, offset });
      const { data: roles } = useAppRoles();
      if (error) return <p>denied</p>;
      return <p>{`page ${offset}: ${data?.length ?? "-"} of ${total ?? "-"}, roles ${roles?.[0]?.permissionKeys.length ?? "-"}`}</p>;
    }
    const client = setup(
      be,
      <>
        <Users offset={0} />
        <GrantBan />
      </>,
    );
    expect(await screen.findByText("page 0: 1 of 1, roles 1")).toBeTruthy();
    cleanup();
    render(
      <GoAuthProvider client={client}>
        <Users offset={20} />
        <Users offset={20} />
        <GrantBan />
      </GoAuthProvider>,
    );
    expect(await screen.findAllByText("page 20: 1 of 1, roles 1")).toHaveLength(2);
    expect(be.count("GET /admin/users?")).toBe(2);
    // The count is keyed by the filters only: another page reuses it.
    expect(be.count("GET /admin/users/count")).toBe(1);
    await act(async () => screen.getByText("grant ban").click());
    expect(await screen.findAllByText("page 20: 1 of 1, roles 2")).toHaveLength(2);
    // Page 0, page 20, then page 20 again; the hidden page 0 waits until shown.
    expect(be.count("GET /admin/users?")).toBe(3);
    expect(be.count("GET /admin/users/count")).toBe(2);
  });

  test("the admin-panel client works with the same hooks", async () => {
    const be = backend();
    const admin = createGoAuthAdminClient({ baseUrl: "", fetch: be.fetch, crossTab: false });
    function Users() {
      const { data, total } = useAdminUsers();
      return <p>{`admin sees ${data?.length ?? "-"} of ${total ?? "-"} as ${admin.useAuth().user?.name ?? "-"}`}</p>;
    }
    render(
      <GoAuthProvider client={admin}>
        <Users />
      </GoAuthProvider>,
    );
    expect(await screen.findByText("admin sees 1 of 1 as Ada")).toBeTruthy();
  });

  test("a refused call lands in error", async () => {
    const be = backend();
    function Denied() {
      const { error } = useAdminUsers();
      return (
        <>
          <p>{error ? `error ${(error as { code: string }).code}` : "ok"}</p>
          <button
            onClick={() =>
              void goAuth.admin.roles.setPermissions({ role: { id: "r-support", revision: 1 }, permissionKeys: [] })
            }
          >
            revoke
          </button>
        </>
      );
    }
    setup(be, <Denied />);
    expect(await screen.findByText("ok")).toBeTruthy();
    await act(async () => screen.getByText("revoke").click());
    expect(await screen.findByText("error forbidden")).toBeTruthy();
  });

  test("signing out forgets admin data", async () => {
    const be = backend();
    function Other() {
      const { data, isLoading } = goAuth.useUserAppAccess("u2");
      return <p>{isLoading ? "loading" : data ? `keys ${data.permissionKeys.length}` : "nothing"}</p>;
    }
    setup(
      be,
      <>
        <Other />
        <GrantBan />
      </>,
    );
    expect(await screen.findByText("keys 0")).toBeTruthy();
    await act(async () => screen.getByText("sign out").click());
    expect(await screen.findByText("nothing")).toBeTruthy();
  });
});

// Compile-time checks: `pnpm typecheck` fails if these stop holding.
export function typeChecks() {
  const config = {
    features: {
      registration: true,
      invites: false,
      oauth: false,
      organizations: true,
      emailChange: false,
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
      inviteSignup: false,
      requireEmailVerification: false,
      requireEmail2FA: false,
    },
    appPermissions: [{ key: "reports.read", name: "Read reports", description: "", defaultFor: [] }],
    orgPermissions: [{ key: "projects.manage", name: "Manage projects", description: "", defaultFor: ["org:admin"] }],
  } as const satisfies GoAuthConfig;
  const typed = createGoAuthClient({ baseUrl: "", config });

  // The client types its permission hooks: no type arguments.
  typed.useCan("reports.read");
  typed.useCan(["goauth.app.users.read", "reports.read"], { any: true });
  // @ts-expect-error not an app key
  typed.useCan("projects.manage");
  typed.useOrgCan("o1", "projects.manage");
  typed.useCan(typed.admin.users.ban);
  typed.useOrgCan("o1", typed.orgs.update);
  // @ts-expect-error not an org key
  typed.useOrgCan("o1", "reports.read");
  expectTypeOf(typed.useAppAccess().data!.can).parameter(0).toEqualTypeOf<"reports.read" | import("@go-auth/client").AppLibraryPermissionKey>();
  expectTypeOf(typed.useUserAppAccess("u1").data!.can).parameter(0).toEqualTypeOf<"reports.read" | import("@go-auth/client").AppLibraryPermissionKey>();

  void (
    <>
      <Can permission="reports.read" />
      <Can orgId="o1" permission="projects.manage" />
      <Can action={typed.admin.users.ban} />
      <Can action={typed.orgs.update} orgId="o1" />
    </>
  );
}
