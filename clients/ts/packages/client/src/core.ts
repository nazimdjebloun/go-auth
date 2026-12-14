import type { GoAuthCookieNames } from "./config.js";
import type { EndpointContext } from "./endpoints/bind.js";
import { isRevisionMismatch } from "./errors.js";
import type { User } from "./generated/types.js";
import type { ResourceKey } from "./resources/keys.js";
import { AuthStoreImpl, type AuthEvents, type InitialAuthState } from "./store/index.js";
import { Transport } from "./transport/index.js";
import type { RequestSpec, TransportConfig, TransportEvents } from "./transport/types.js";
import type { MeResponse } from "./types.js";

/** Every event a client emits. */
export type ClientEvents<U = User> = AuthEvents<U> & TransportEvents;

/** Subscribe to client events. `on` returns an unsubscribe function. */
export interface AuthEventsApi<U = User> {
  on<K extends keyof ClientEvents<U>>(event: K, listener: (payload: ClientEvents<U>[K]) => void): () => void;
  off<K extends keyof ClientEvents<U>>(event: K, listener: (payload: ClientEvents<U>[K]) => void): void;
}

/** A request to an app route behind go-auth's middleware (`RequireAuth`, `RequireCSRF`). */
export type AppRequest = Omit<RequestSpec, "feature"> & {
  /**
   * The go-auth data this request changes, as cache key prefixes: after it
   * succeeds (or fails with `revision_mismatch`), the client emits `changed`
   * and framework hooks showing that data reload, as after go-auth's own
   * writes. For a route of yours that changes go-auth data through the Go
   * services, such as joining an org by code:
   *
   * ```ts
   * await goAuth.request({ method: "POST", path: "/join", body: { code }, changes: [["orgs"]] });
   * ```
   *
   * Keys: `["sessions"]`, `["access"]`, `["orgs"]`, `["org", orgId]` (one org
   * and all its parts), `["app"]`, `["admin"]`; see `goAuthQueries`.
   */
  changes?: readonly ResourceKey[] | undefined;
};

/** `fetch`'s own signature; see {@link Transport.fetch}. */
export type FetchFunction = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

/** Listeners for {@link ClientEvents}, keyed by event name. */
export type ClientEventListeners<U = User> = {
  readonly [K in keyof ClientEvents<U>]?: (payload: ClientEvents<U>[K]) => void;
};

/**
 * Identifies a client in cache keys: the app and admin clients (or two
 * backends) must never share cached data.
 */
export type ClientKey = readonly ["go-auth", "app" | "admin", string];

export interface CoreConfig<U> extends TransportConfig {
  initialState?: InitialAuthState<U> | undefined;
  /**
   * Sync sign-in and sign-out across browser tabs with `BroadcastChannel`.
   * Default `true` in browsers; never used outside one.
   */
  crossTab?: boolean | undefined;
  /**
   * Reload the session when the tab becomes visible or focused again, or the
   * network comes back (at most every 5 seconds, and only with a session to
   * check or a failed load to retry). A session revoked or an account banned
   * elsewhere is then noticed without waiting for a failed request. Default
   * `true` in browsers; never used outside one.
   */
  revalidateOnFocus?: boolean | undefined;
  /**
   * Listeners added when the client is created, the same events as
   * `client.events.on`:
   *
   * ```ts
   * createGoAuthClient({
   *   baseUrl: "/api",
   *   on: {
   *     signedOut: ({ reason }) => { if (reason === "expired") toast("Your session ended") },
   *   },
   * });
   * ```
   *
   * `signedIn` fires when a session starts or is loaded (a sign-in, the
   * first load finding one, another tab signing in); `signedOut` when it
   * ends, with why: `"logout"`, `"expired"`, `"revoked"`, `"banned"`,
   * `"remote"` (another tab), ...
   */
  on?: ClientEventListeners<U> | undefined;
}

/** Shared construction for the app and admin clients. */
export function createCore<U extends User>(config: CoreConfig<U>, context: "app" | "admin", cookieNames?: GoAuthCookieNames) {
  const admin = context === "admin";
  const transport = new Transport(config, admin ? "admin" : undefined, admin ? cookieNames?.adminCsrf : cookieNames?.csrf);
  const inBrowser = typeof window !== "undefined" && typeof document !== "undefined";
  const store = new AuthStoreImpl<U>(() => transport.request<MeResponse<U>>({ method: "GET", path: "/auth/me" }), {
    initialState: config.initialState,
    crossTabChannel: inBrowser && config.crossTab !== false ? `go-auth:${context}:${transport.baseUrl}` : undefined,
    onRemoteAuthChange: () => transport.resetCsrf(),
  });
  transport.events.on("requestError", store.handleRequestError);
  const unwatch = inBrowser && config.revalidateOnFocus !== false ? watchPage(store.revalidate) : undefined;

  const fromTransport = (event: string): event is keyof TransportEvents => event === "requestError" || event === "changed";
  const events: AuthEventsApi<U> = {
    on(event, listener) {
      return fromTransport(event)
        ? transport.events.on(event, listener as never)
        : store.events.on(event as keyof AuthEvents<U>, listener as never);
    },
    off(event, listener) {
      if (fromTransport(event)) transport.events.off(event, listener as never);
      else store.events.off(event as keyof AuthEvents<U>, listener as never);
    },
  };
  for (const [event, listener] of Object.entries(config.on ?? {})) {
    if (listener) events.on(event as keyof ClientEvents<U>, listener as never);
  }
  const ctx: EndpointContext<U> = { transport, fx: store };
  return {
    transport,
    store,
    ctx,
    events,
    key: Object.freeze(["go-auth", context, transport.baseUrl]) as ClientKey,
    request: async <T = unknown>(spec: AppRequest): Promise<T> => {
      const { changes, ...rest } = spec;
      if (changes === undefined) return transport.request<T>(rest);
      const changed = () =>
        transport.events.emit("changed", { endpoint: "request", input: { method: rest.method, path: rest.path }, changes: [...changes] });
      let result: T;
      try {
        result = await transport.request<T>(rest);
      } catch (err) {
        if (isRevisionMismatch(err)) changed();
        throw err;
      }
      changed();
      return result;
    },
    fetch: ((input, init) => transport.fetch(input, init)) as FetchFunction,
    dispose: () => {
      unwatch?.();
      store.dispose();
      transport.events.clear();
    },
  };
}

/**
 * Calls `onReturn` when the user comes back to the page: the tab becomes
 * visible, the window gets focus, or the browser goes back online. Returns
 * the function that stops listening, or `undefined` without DOM events.
 */
function watchPage(onReturn: () => void): (() => void) | undefined {
  const win = window as Partial<Pick<Window, "addEventListener" | "removeEventListener">>;
  const doc = document as Partial<Pick<Document, "addEventListener" | "removeEventListener" | "visibilityState">>;
  if (typeof win.addEventListener !== "function" || typeof doc.addEventListener !== "function") return undefined;
  const onVisible = () => {
    if (doc.visibilityState !== "hidden") onReturn();
  };
  win.addEventListener("focus", onReturn);
  win.addEventListener("online", onReturn);
  doc.addEventListener("visibilitychange", onVisible);
  return () => {
    win.removeEventListener?.("focus", onReturn);
    win.removeEventListener?.("online", onReturn);
    doc.removeEventListener?.("visibilitychange", onVisible);
  };
}
