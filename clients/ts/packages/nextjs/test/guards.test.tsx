// @vitest-environment jsdom
import { act, cleanup, render, screen } from "@testing-library/react";
import { useState } from "react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { FetchLike } from "@go-auth/react";

const router = vi.hoisted(() => ({ replace: vi.fn(), refresh: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => router, usePathname: () => "/orgs" }));

const { createGoAuthClient, GoAuthProvider, GuestOnly, RequireAuth, signInHref } = await import("../src/index.js");

const USER = { id: "u1", email: "ada@example.com", name: "Ada", role: "user", isVerified: true, hasPassword: true };
const SESSION = { id: "s1", userId: "u1", isRevoked: false, expiresAt: "2026-02-01T00:00:00Z", createdAt: "2026-01-01T00:00:00Z" };

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function clientFor(signedIn: boolean) {
  const fetch: FetchLike = async (input) => {
    const path = new URL(input, "http://test.local").pathname;
    if (path === "/auth/me") {
      return signedIn
        ? json(200, { step: "authenticated", user: USER, session: SESSION, hasPassword: true })
        : json(401, { error: "unauthorized", message: "unauthorized" });
    }
    throw new Error(`unexpected ${path}`);
  };
  return createGoAuthClient({ baseUrl: "http://test.local", fetch, crossTab: false });
}

afterEach(cleanup);
beforeEach(() => {
  router.replace.mockClear();
  router.refresh.mockClear();
  window.history.replaceState(null, "", "/");
});

describe("RequireAuth", () => {
  test("renders the page for a signed-in user", async () => {
    render(
      <GoAuthProvider client={clientFor(true)}>
        <RequireAuth loading={<p>loading</p>}>
          <p>dashboard</p>
        </RequireAuth>
      </GoAuthProvider>,
    );
    expect(await screen.findByText("dashboard")).toBeTruthy();
    expect(router.replace).not.toHaveBeenCalled();
  });

  test("sends anyone else to sign-in, with this page to come back to", async () => {
    window.history.replaceState(null, "", "/orgs/1?tab=members");
    render(
      <GoAuthProvider client={clientFor(false)}>
        <RequireAuth signInPath="/sign-in" loading={<p>loading</p>}>
          <p>dashboard</p>
        </RequireAuth>
      </GoAuthProvider>,
    );
    await act(async () => {});
    expect(screen.queryByText("dashboard")).toBeNull();
    expect(router.replace).toHaveBeenCalledWith("/sign-in?next=%2Forgs%2F1%3Ftab%3Dmembers");
  });
});

/** Ends the session the way the store does after a sign-out or a lost session. */
const endSession = (client: ReturnType<typeof clientFor>, reason: string) =>
  (client.store as unknown as { signOut(reason: string): void }).signOut(reason);

describe("when the session ends in the browser", () => {
  async function signedInPage(client: ReturnType<typeof clientFor>, afterSignOut?: string) {
    window.history.replaceState(null, "", "/orgs/1");
    render(
      <GoAuthProvider client={client} afterSignOut={afterSignOut}>
        <RequireAuth>
          <p>dashboard</p>
        </RequireAuth>
      </GoAuthProvider>,
    );
    await screen.findByText("dashboard");
  }

  test("signing out yourself goes to sign-in without ?next=; server components reload", async () => {
    const client = clientFor(true);
    await signedInPage(client);
    await act(async () => endSession(client, "logout"));
    expect(router.refresh).toHaveBeenCalledOnce();
    expect(router.replace).toHaveBeenLastCalledWith("/login");
  });

  test("an expired session keeps ?next=, so the same user comes back", async () => {
    const client = clientFor(true);
    await signedInPage(client);
    await act(async () => endSession(client, "expired"));
    expect(router.refresh).toHaveBeenCalledOnce();
    expect(router.replace).toHaveBeenLastCalledWith("/login?next=%2Forgs%2F1");
  });

  test("signed-in client components never render signed out while the page changes", async () => {
    const client = clientFor(true);
    function UserName() {
      return <p>{client.useUser().name}</p>;
    }
    // A router whose replace() renders the next page, as Next.js's does.
    let navigate: (path: string) => void = () => {};
    router.replace.mockImplementation((path: string) => navigate(path));
    function App() {
      const [path, setPath] = useState("/orgs");
      navigate = setPath;
      return (
        // Started from the session the server read, as in a server-rendered app.
        <GoAuthProvider client={client} initialState={{ user: USER, session: SESSION }} afterSignOut="/login" signingOut={<p>signing out</p>}>
          {path === "/login" ? <p>sign-in page</p> : <UserName />}
        </GoAuthProvider>
      );
    }
    render(<App />);
    expect(await screen.findByText("Ada")).toBeTruthy();
    // useUser() throws when signed out; the provider never renders it then.
    await act(async () => endSession(client, "logout"));
    expect(router.replace).toHaveBeenCalledWith("/login");
    expect(await screen.findByText("sign-in page")).toBeTruthy();
    router.replace.mockReset();
  });

  test("afterSignOut sends a sign-out there instead of reloading", async () => {
    const client = clientFor(true);
    render(
      <GoAuthProvider client={client} afterSignOut="/login">
        <p>server-rendered page</p>
      </GoAuthProvider>,
    );
    await act(async () => {});
    await act(async () => endSession(client, "logout"));
    expect(router.replace).toHaveBeenCalledWith("/login");
    expect(router.refresh).not.toHaveBeenCalled();
  });
});

describe("GuestOnly", () => {
  test("shows the form to a visitor who is not signed in", async () => {
    render(
      <GoAuthProvider client={clientFor(false)}>
        <GuestOnly>
          <p>sign-in form</p>
        </GuestOnly>
      </GoAuthProvider>,
    );
    expect(await screen.findByText("sign-in form")).toBeTruthy();
    expect(router.replace).not.toHaveBeenCalled();
  });

  test("sends a signed-in user to ?next= on this site, else redirectTo", async () => {
    window.history.replaceState(null, "", "/login?next=%2Forgs%2F2");
    render(
      <GoAuthProvider client={clientFor(true)}>
        <GuestOnly redirectTo="/orgs">
          <p>sign-in form</p>
        </GuestOnly>
      </GoAuthProvider>,
    );
    await act(async () => {});
    expect(router.replace).toHaveBeenLastCalledWith("/orgs/2");
    cleanup();

    window.history.replaceState(null, "", "/login?next=%2F%2Fevil.example");
    render(
      <GoAuthProvider client={clientFor(true)}>
        <GuestOnly redirectTo="/orgs">
          <p>sign-in form</p>
        </GuestOnly>
      </GoAuthProvider>,
    );
    await act(async () => {});
    expect(router.replace).toHaveBeenLastCalledWith("/orgs");
  });
});

test("signInHref adds only a path on this site, and not the sign-in page itself", () => {
  expect(signInHref("/login", "/orgs?x=1")).toBe("/login?next=%2Forgs%3Fx%3D1");
  expect(signInHref("/login", "/login")).toBe("/login");
  expect(signInHref("/login", "https://evil.example")).toBe("/login");
  expect(signInHref("/login", "//evil.example")).toBe("/login");
  expect(signInHref("/login?lang=fr", "/orgs")).toBe("/login?lang=fr&next=%2Forgs");
});
