// @vitest-environment node
// Server rendering: client component modules, and so a module-level client,
// are shared by every request a server handles.
import { renderToString } from "react-dom/server";
import { afterEach, describe, expect, test, vi } from "vitest";
import type { CurrentUser, InitialAuthState, User } from "@go-auth/client";
import { AuthGate, createGoAuthClient, GoAuthProvider, useSessions } from "../src/index.js";

const user = (id: string, name: string) =>
  ({
    id, name, email: `${id}@example.com`, role: "user", isVerified: true, isBanned: false, twoFactorEnabled: false,
    orgOwnerCount: 0, createdAt: "2026-01-01T00:00:00Z", updatedAt: "2026-01-01T00:00:00Z", hasPassword: true,
  }) as CurrentUser<User>;

const requests: string[] = [];
// lib/go-auth.ts: one client for the whole module graph.
const goAuth = createGoAuthClient({
  baseUrl: "http://go-auth.test",
  fetch: async (input) => {
    requests.push(input);
    throw new Error("the server render must not call go-auth");
  },
});

function Name() {
  const { user } = goAuth.useAuth();
  return <p>{user ? user.name : "anonymous"}</p>;
}

function Page({ initialState }: { initialState?: InitialAuthState | undefined }) {
  return (
    <GoAuthProvider client={goAuth} initialState={initialState}>
      <Name />
      <AuthGate loading={<p>gate loading</p>} signedOut={<p>gate signed out</p>}>
        <p>gate signed in</p>
      </AuthGate>
    </GoAuthProvider>
  );
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("server rendering with a module-level client", () => {
  test("each request renders its own visitor", () => {
    expect(renderToString(<Page initialState={{ user: user("u1", "Alice") }} />)).toContain("Alice");
    const bob = renderToString(<Page initialState={{ user: user("u2", "Bob") }} />);
    expect(bob).toContain("Bob");
    expect(bob).not.toContain("Alice");
    const anonymous = renderToString(<Page initialState={{ user: null }} />);
    expect(anonymous).toContain("anonymous");
    expect(anonymous).toContain("gate signed out");
    // Without a server-loaded session the page renders loading, not a previous visitor.
    expect(renderToString(<Page />)).toContain("gate loading");
  });

  test("the shared store never holds a visitor's session", () => {
    renderToString(<Page initialState={{ user: user("u1", "Alice") }} />);
    expect(goAuth.store.getSnapshot().status).toBe("loading");
    expect(goAuth.store.getServerSnapshot().status).toBe("loading");
    expect(requests).toEqual([]);
  });

  test("a data hook renders loading, not empty, and loads nothing", () => {
    function Sessions() {
      const sessions = useSessions();
      if (sessions.isLoading) return <p>sessions loading</p>;
      return <p>{sessions.data ? "sessions loaded" : "no sessions"}</p>;
    }
    const html = renderToString(
      <GoAuthProvider client={goAuth} initialState={{ user: user("u1", "Alice") }}>
        <Sessions />
      </GoAuthProvider>,
    );
    expect(html).toContain("sessions loading");
    // Signed out, nothing will load: the hook is idle.
    const anonymous = renderToString(
      <GoAuthProvider client={goAuth} initialState={{ user: null }}>
        <Sessions />
      </GoAuthProvider>,
    );
    expect(anonymous).toContain("no sessions");
    expect(requests).toEqual([]);
  });

  test("store.hydrate() is ignored on the server, with a warning", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const client = createGoAuthClient({ baseUrl: "http://go-auth.test" });
    expect(client.store.hydrate({ user: user("u1", "Alice") })).toBe(false);
    expect(client.store.hydrate({ user: user("u2", "Bob") })).toBe(false);
    expect(client.store.getSnapshot().status).toBe("loading");
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]?.[0])).toMatch(/ignored outside a browser/);
  });
});
