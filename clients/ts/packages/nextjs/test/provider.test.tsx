// @vitest-environment jsdom
// <GoAuthProvider initialState={promise}>: the root layout hands the session
// over without awaiting it, and the provider waits for it inside <Suspense>.
import { act, cleanup, render, screen } from "@testing-library/react";
import { Component, Suspense, type ReactNode } from "react";
import { hydrateRoot } from "react-dom/client";
import { prerender } from "react-dom/static";
import { afterEach, expect, test, vi } from "vitest";

const router = vi.hoisted(() => ({ replace: vi.fn(), refresh: vi.fn() }));
// usePathname() is request data on a dynamic route; a test makes it suspend.
const nav = vi.hoisted(() => ({ pathname: (): string => "/orgs" }));
vi.mock("next/navigation", () => ({ useRouter: () => router, usePathname: () => nav.pathname() }));

const { createGoAuthClient, GoAuthProvider } = await import("../src/index.js");
const { json, mockFetch, signedIn, testSession, testUser } = await import("../src/testing.js");

type Client = ReturnType<typeof createGoAuthClient>;
type Initial = Parameters<typeof GoAuthProvider>[0]["initialState"];

const USER = testUser({ name: "Ada" });

function setup() {
  const backend = mockFetch({
    routes: { "GET /auth/me": json(200, { step: "authenticated", user: USER, session: testSession(), hasPassword: true }) },
  });
  const client = createGoAuthClient({ baseUrl: "", fetch: backend.fetch, crossTab: false });
  const meCalls = () => backend.calls().filter((r) => r.path === "/auth/me").length;
  return { client, meCalls };
}

function Who({ client }: { client: Client }) {
  const { user, isLoading } = client.useAuth();
  return <p>{isLoading ? "checking" : user ? `hi ${user.name}` : "signed out"}</p>;
}

function Page({ client, initialState, children }: { client: Client; initialState: Initial; children?: ReactNode }) {
  return (
    <Suspense fallback={<p>loading</p>}>
      <GoAuthProvider client={client} initialState={initialState}>
        <Who client={client} />
        {children}
      </GoAuthProvider>
    </Suspense>
  );
}

async function html(node: ReactNode): Promise<string> {
  const { prelude } = await prerender(node);
  return new Response(prelude).text();
}

afterEach(() => {
  cleanup();
  nav.pathname = () => "/orgs";
});

test("the server render waits for the session and renders signed in", async () => {
  const { client, meCalls } = setup();
  const out = await html(<Page client={client} initialState={Promise.resolve(signedIn(USER))} />);
  expect(out).toContain("hi Ada");
  expect(out).not.toContain("loading");
  expect(meCalls()).toBe(0);
});

test("in the browser it shows the fallback until the session arrives, then loads nothing", async () => {
  const { client, meCalls } = setup();
  let resolve!: (state: Awaited<Initial>) => void;
  const session = new Promise<Awaited<Initial>>((r) => (resolve = r));
  // Rendered in an awaited act: React retries a suspended render only then.
  await act(async () => void render(<Page client={client} initialState={session} />));
  expect(screen.getByText("loading")).toBeTruthy();
  await act(async () => resolve(signedIn(USER)));
  expect(await screen.findByText("hi Ada")).toBeTruthy();
  expect(meCalls()).toBe(0);
});

test("a Promise of undefined (no session to hand over) lets the client load it", async () => {
  const { client, meCalls } = setup();
  await act(async () => void render(<Page client={client} initialState={Promise.resolve(undefined)} />));
  expect(await screen.findByText("hi Ada")).toBeTruthy();
  expect(meCalls()).toBe(1);
});

test("hydration matches the server render, with no second session load", async () => {
  const server = setup();
  const container = document.createElement("div");
  container.innerHTML = await html(<Page client={server.client} initialState={Promise.resolve(signedIn(USER))} />);
  document.body.appendChild(container);

  // The browser gets its own Promise of the same session, as from the RSC payload.
  const browser = setup();
  const mismatches: unknown[] = [];
  await act(async () => {
    hydrateRoot(container, <Page client={browser.client} initialState={Promise.resolve(signedIn(USER))} />, {
      onRecoverableError: (err) => void mismatches.push(err),
    });
  });
  await act(async () => new Promise((r) => setTimeout(r, 20)));
  expect(mismatches).toEqual([]);
  expect(container.textContent).toContain("hi Ada");
  expect(browser.meCalls()).toBe(0);
  container.remove();
});

class Boundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  override state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  override render() {
    return this.state.error ? <p>failed: {this.state.error.message}</p> : this.props.children;
  }
}

test("a session read that failed reaches the error boundary, as an awaited one would", async () => {
  const { client } = setup();
  const errors = vi.spyOn(console, "error").mockImplementation(() => {});
  const failed = Promise.reject(new Error("go-auth unreachable"));
  await act(async () => void render(<Boundary><Page client={client} initialState={failed} /></Boundary>));
  expect(await screen.findByText("failed: go-auth unreachable")).toBeTruthy();
  errors.mockRestore();
});

test("the awaited value still works", async () => {
  const { client, meCalls } = setup();
  render(<Page client={client} initialState={signedIn(USER)} />);
  expect(screen.getByText("hi Ada")).toBeTruthy();
  expect(meCalls()).toBe(0);
});

test("the page renders while the path is not known yet (a dynamic route prerendering)", async () => {
  const { client } = setup();
  nav.pathname = () => {
    throw new Promise(() => {}); // never known, as during a prerender
  };
  render(
    <Suspense fallback={<p>loading</p>}>
      <GoAuthProvider client={client}>
        <Who client={client} />
      </GoAuthProvider>
    </Suspense>,
  );
  // The provider reads the path in a boundary of its own: the page does not wait.
  expect(await screen.findByText("hi Ada")).toBeTruthy();
  expect(screen.queryByText("loading")).toBeNull();
});
