import { act, cleanup, render, screen } from "@testing-library/react";
import { hydrateRoot } from "react-dom/client";
import { renderToString } from "react-dom/server";
import { afterEach, describe, expect, expectTypeOf, test } from "vitest";
import { type CurrentUser, type FetchLike, type FixedRoleUser, type User } from "@go-auth/client";
import { AuthGate, createGoAuthClient, GoAuthProvider, type GoAuthReactClient } from "../src/index.js";

afterEach(cleanup);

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

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

/** A backend with one user who is signed in until they sign out. */
function backend(signedIn: boolean) {
  const calls: string[] = [];
  const fetch: FetchLike = async (input, init) => {
    const key = `${init.method ?? "GET"} ${new URL(input, "http://test.local").pathname}`;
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
    throw new Error(`unexpected ${key}`);
  };
  return { fetch, calls };
}

type Client = GoAuthReactClient<any>;

function Whoami({ client }: { client: Client }) {
  const { user, isLoading, isAuthenticated } = client.useAuth();
  if (isLoading) return <p>loading</p>;
  if (!isAuthenticated) return <p>signed out</p>;
  return <p>hi {user.name}</p>;
}

describe("GoAuthProvider and useAuth", () => {
  test("loads the session once and renders the user", async () => {
    const { fetch, calls } = backend(true);
    const client = createGoAuthClient({ baseUrl: "", fetch, crossTab: false });
    render(
      <GoAuthProvider client={client}>
        <Whoami client={client} />
        <Whoami client={client} />
      </GoAuthProvider>,
    );
    expect(screen.getAllByText("loading")).toHaveLength(2);
    expect(await screen.findAllByText("hi Ada")).toHaveLength(2);
    expect(calls.filter((c) => c === "GET /auth/me")).toHaveLength(1);
  });

  test("re-renders on sign-out", async () => {
    const { fetch } = backend(true);
    const client = createGoAuthClient({ baseUrl: "", fetch, crossTab: false });
    render(
      <GoAuthProvider client={client}>
        <Whoami client={client} />
        <button onClick={() => void client.signOut()}>sign out</button>
      </GoAuthProvider>,
    );
    await screen.findByText("hi Ada");
    await act(async () => screen.getByText("sign out").click());
    expect(await screen.findByText("signed out")).toBeTruthy();
  });

  test("a missing session renders signed out", async () => {
    const { fetch } = backend(false);
    const client = createGoAuthClient({ baseUrl: "", fetch, crossTab: false });
    render(
      <GoAuthProvider client={client}>
        <Whoami client={client} />
      </GoAuthProvider>,
    );
    expect(await screen.findByText("signed out")).toBeTruthy();
  });

  test("components outside the provider say what is missing", () => {
    const quiet = console.error;
    console.error = () => {};
    try {
      expect(() => render(<AuthGate />)).toThrow("inside <GoAuthProvider>");
    } finally {
      console.error = quiet;
    }
  });
});

describe("GoAuthProvider initialState", () => {
  const ALICE = { ...USER, hasPassword: true } as CurrentUser<User>;

  test("seeds the store before the first render, without a request", async () => {
    const be = backend(true);
    const goAuth = createGoAuthClient({ baseUrl: "", fetch: be.fetch, crossTab: false });
    function Name() {
      return <p>{goAuth.useAuth().user?.name ?? "nobody"}</p>;
    }
    render(
      <GoAuthProvider client={goAuth} initialState={{ user: ALICE, session: SESSION }}>
        <Name />
      </GoAuthProvider>,
    );
    expect(screen.getByText("Ada")).toBeTruthy(); // the first render, not after a load
    await act(async () => {});
    expect(be.calls).not.toContain("GET /auth/me");
    expect(goAuth.store.getSnapshot().status).toBe("signedIn");
  });

  test("hydrates the server's HTML without a mismatch", async () => {
    const page = (client: ReturnType<typeof createGoAuthClient>) => {
      function Name() {
        return <p>{client.useAuth().user?.name ?? "nobody"}</p>;
      }
      return (
        <GoAuthProvider client={client} initialState={{ user: ALICE, session: SESSION }}>
          <Name />
        </GoAuthProvider>
      );
    };
    const container = document.createElement("div");
    container.innerHTML = renderToString(page(createGoAuthClient({ baseUrl: "", crossTab: false })));
    expect(container.textContent).toBe("Ada");

    const be = backend(true);
    const browser = createGoAuthClient({ baseUrl: "", fetch: be.fetch, crossTab: false });
    const recoverable: unknown[] = [];
    await act(async () => {
      hydrateRoot(container, page(browser), { onRecoverableError: (err) => recoverable.push(err) });
    });
    expect(recoverable).toEqual([]);
    expect(container.textContent).toBe("Ada");
    expect(be.calls).not.toContain("GET /auth/me");
  });

  test("a store that already loaded keeps its own state", async () => {
    const be = backend(false);
    const goAuth = createGoAuthClient({ baseUrl: "", fetch: be.fetch, crossTab: false });
    await goAuth.store.init();
    function Name() {
      return <p>{goAuth.useAuth().user?.name ?? "nobody"}</p>;
    }
    render(
      <GoAuthProvider client={goAuth} initialState={{ user: ALICE, session: SESSION }}>
        <Name />
      </GoAuthProvider>,
    );
    expect(screen.getByText("nobody")).toBeTruthy();
  });
});

describe("AuthGate and useUser", () => {
  function Name({ client }: { client: Client }) {
    return <p>name {client.useUser().name}</p>;
  }

  test("renders children for a signed-in user, with useUser inside", async () => {
    const { fetch } = backend(true);
    const client = createGoAuthClient({ baseUrl: "", fetch, crossTab: false });
    render(
      <GoAuthProvider client={client}>
        <AuthGate loading={<p>loading</p>} signedOut={<p>please sign in</p>}>
          <Name client={client} />
        </AuthGate>
      </GoAuthProvider>,
    );
    expect(screen.getByText("loading")).toBeTruthy();
    expect(await screen.findByText("name Ada")).toBeTruthy();
    await act(async () => void (await client.signOut()));
    expect(await screen.findByText("please sign in")).toBeTruthy();
  });

  test("a failed session load shows error with a working retry", async () => {
    let up = false;
    const { fetch: signedIn } = backend(true);
    const fetch: FetchLike = (input, init) => (up ? signedIn(input, init) : Promise.reject(new TypeError("offline")));
    const client = createGoAuthClient({ baseUrl: "", fetch, crossTab: false });
    render(
      <GoAuthProvider client={client}>
        <AuthGate
          signedOut={<p>please sign in</p>}
          error={(_err, retry) => (
            <button
              onClick={() => {
                up = true;
                retry();
              }}
            >
              retry
            </button>
          )}
        >
          <Name client={client} />
        </AuthGate>
      </GoAuthProvider>,
    );
    await act(async () => (await screen.findByText("retry")).click());
    expect(await screen.findByText("name Ada")).toBeTruthy();
  });

  test("useUser without a signed-in user says why", async () => {
    const { fetch } = backend(false);
    const client = createGoAuthClient({ baseUrl: "", fetch, crossTab: false });
    await client.store.init();
    const quiet = console.error;
    console.error = () => {};
    try {
      expect(() => render(<Name client={client} />)).toThrow("needs a signed-in user");
    } finally {
      console.error = quiet;
    }
  });
});

// Compile-time checks: `pnpm typecheck` fails if these stop holding.
function typeChecks() {
  const minimal = createGoAuthClient({ baseUrl: "", features: { appPermissions: false } });
  const plainClient = createGoAuthClient({ baseUrl: "" });
  function Typed() {
    // The client types its hooks: no type arguments.
    const state = minimal.useAuth();
    if (state.isAuthenticated) expectTypeOf(state.user).toEqualTypeOf<CurrentUser<FixedRoleUser>>();
    expectTypeOf(minimal.useUser()).toEqualTypeOf<CurrentUser<FixedRoleUser>>();
    const plain = plainClient.useAuth();
    if (plain.status === "signedIn") expectTypeOf(plain.user).toEqualTypeOf<CurrentUser<User>>();
    else expectTypeOf(plain.user).toEqualTypeOf<null>();
    // @ts-expect-error appPermissions is off for this client
    minimal.access;
    return null;
  }
  void Typed;
}
void typeChecks;
