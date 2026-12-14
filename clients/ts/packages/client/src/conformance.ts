/**
 * Conformance checks for a framework binding of `@go-auth/client/resources`
 * (a Vue, Svelte or Solid package): the behavior every go-auth data hook
 * must have, whatever its framework. Each check builds its own client and
 * fake backend, and throws when the binding gets it wrong; run them with
 * any test runner:
 *
 * ```ts
 * for (const check of resourceConformance(myAdapter)) test(check.name, check.run);
 * ```
 */
import type { InitialAuthState } from "./store/index.js";
import type { FetchLike } from "./transport/types.js";
import type { Query, ResourceClient } from "./resources/queries.js";
import type { ResourceState } from "./resources/cache.js";
import { goAuthQueries } from "./resources/queries.js";
import { json, mockFetch, signedIn, testSession, testUser, type MockFetch } from "./mock.js";

/** One mounted view of a query: what the binding shows now. */
export interface MountedResource {
  /** The state the view shows now (`data`, `error`, `isLoading`). */
  read(): ResourceState<unknown>;
  unmount(): void | Promise<void>;
}

/** What the checks need from a binding. */
export interface ResourceAdapter {
  /** Creates the binding's client (its own wrapper of `createGoAuthClient`). */
  createClient(options: { baseUrl: string; fetch: FetchLike; initialState?: InitialAuthState | undefined }): ResourceClient;
  /** Shows `query` from `client` the way an app would in the browser (a component using the binding's hook). */
  mount(client: ResourceClient, query: Query<unknown>): MountedResource | Promise<MountedResource>;
  /**
   * Renders `query` on the server with a session the server loaded, and
   * returns the state the server-rendered view showed. Leave it out for a
   * binding that does not render on a server.
   */
  renderOnServer?(client: ResourceClient, initialState: InitialAuthState, query: Query<unknown>): ResourceState<unknown> | Promise<ResourceState<unknown>>;
  /** Lets pending framework updates run (React's `act`); default: one macrotask. */
  flush?(): Promise<void>;
}

/** One check: a name for the test, and the function that throws when the binding fails it. */
export interface ConformanceCheck {
  readonly name: string;
  run(): Promise<void>;
}

/** The sessions list the fake backend answers with. */
const sessionsList = () => ({ sessions: [testSession()], currentSessionId: "session-1" });

/** The checks a binding must pass. See the module documentation. */
export function resourceConformance(adapter: ResourceAdapter): ConformanceCheck[] {
  const flush = adapter.flush ?? (() => new Promise<void>((resolve) => setTimeout(resolve, 0)));

  async function until(what: string, ok: () => boolean, timeoutMs = 2_000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      await flush();
      if (ok()) return;
      if (Date.now() > deadline) throw new Error(`conformance: timed out waiting until ${what}`);
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
  }

  function setup(routes: Record<string, Response | Response[]>, initialState: InitialAuthState | undefined = signedIn()) {
    const backend: MockFetch = mockFetch({ routes });
    const client = adapter.createClient({ baseUrl: "", fetch: backend.fetch, initialState });
    const gets = (path: string) => backend.calls().filter((r) => r.method === "GET" && r.path === path).length;
    return { backend, client, gets };
  }

  const checks: ConformanceCheck[] = [
    {
      name: "a view loads its query and shows the data",
      async run() {
        const { client, gets } = setup({ "GET /auth/sessions": json(200, sessionsList()) });
        const view = await adapter.mount(client, goAuthQueries.sessions());
        await until("the sessions load", () => view.read().data !== undefined);
        expect(view.read().isLoading === false && view.read().error === null, "a loaded view is neither loading nor failed");
        expect(gets("/auth/sessions") === 1, `one request, got ${gets("/auth/sessions")}`);
        await view.unmount();
      },
    },
    {
      name: "two views of the same key share one request",
      async run() {
        const { client, gets } = setup({ "GET /auth/sessions": json(200, sessionsList()) });
        const a = await adapter.mount(client, goAuthQueries.sessions());
        const b = await adapter.mount(client, goAuthQueries.sessions());
        await until("both views show the data", () => a.read().data !== undefined && b.read().data !== undefined);
        expect(gets("/auth/sessions") === 1, `one request for both views, got ${gets("/auth/sessions")}`);
        await a.unmount();
        await b.unmount();
      },
    },
    {
      name: "nothing loads while signed out",
      async run() {
        const { client, gets } = setup({ "GET /auth/sessions": json(200, sessionsList()) }, { user: null });
        const view = await adapter.mount(client, goAuthQueries.sessions());
        await flush();
        await flush();
        expect(gets("/auth/sessions") === 0, "a signed-out view sent a request");
        expect(view.read().data === undefined && !view.read().isLoading, "a signed-out view is idle (no data, not loading)");
        await view.unmount();
      },
    },
    {
      name: "a write reloads the data it changed",
      async run() {
        const { client, gets } = setup({
          "GET /auth/sessions": json(200, sessionsList()),
          "DELETE /auth/sessions/session-2": json(200, { message: "revoked" }),
        });
        const view = await adapter.mount(client, goAuthQueries.sessions());
        await until("the sessions load", () => view.read().data !== undefined);
        await (client as unknown as { sessions: { revoke(input: { sessionId: string }): Promise<unknown> } }).sessions.revoke({ sessionId: "session-2" });
        await until("the sessions reload after the write", () => gets("/auth/sessions") === 2);
        await view.unmount();
      },
    },
    {
      name: "signing out empties the view and never shows the previous user's data",
      async run() {
        const { client } = setup({
          "GET /auth/sessions": json(200, sessionsList()),
          "POST /auth/logout": json(200, { step: "sign_in", message: "bye" }),
        });
        const view = await adapter.mount(client, goAuthQueries.sessions());
        await until("the sessions load", () => view.read().data !== undefined);
        await (client as unknown as { signOut(): Promise<unknown> }).signOut();
        await until("the view forgets the data", () => view.read().data === undefined);
        await view.unmount();
      },
    },
  ];

  const renderOnServer = adapter.renderOnServer;
  if (renderOnServer) {
    checks.push({
      name: "a server render loads nothing and shows loading, not an empty value",
      async run() {
        const { client, backend } = setup({ "GET /auth/sessions": json(200, sessionsList()) }, undefined);
        const state = await renderOnServer(client, signedIn(testUser()), goAuthQueries.sessions());
        expect(backend.requests.length === 0, `the server render sent ${backend.requests.length} request(s)`);
        expect(state.isLoading && state.data === undefined, "an active query renders as loading on the server");
      },
    });
  }
  return checks;
}

function expect(condition: boolean, message: string): void {
  if (!condition) throw new Error(`conformance: ${message}`);
}
