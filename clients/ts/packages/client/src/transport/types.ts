import type { GoAuthError, GoAuthNetworkError } from "../errors.js";
import type { Feature } from "../features.js";
import type { ResourceKey } from "../resources/keys.js";

export type HttpMethod = "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS";

/** What `onRequest` sees before each request is sent. */
export interface RequestContext {
  readonly method: HttpMethod;
  readonly url: string;
  /** Mutable: hooks may add headers. */
  readonly headers: Headers;
}

/** What `onResponse` sees after each response arrives. */
export interface ResponseContext {
  readonly method: HttpMethod;
  readonly url: string;
  /** A clone of the response; reading its body does not affect the SDK. */
  readonly response: Response;
}

export type FetchLike = (input: string, init: RequestInit) => Promise<Response>;

/**
 * Cookie access for a client that runs on a server (Next.js route handlers,
 * middleware, Remix loaders): the browser's cookies come in through `get`,
 * and go-auth's `Set-Cookie` headers go back out through `set`.
 *
 * go-auth refreshes an expired session on any authenticated request and
 * rotates the refresh token while doing so. A server-side client that drops
 * those `Set-Cookie` headers leaves the browser holding a token the server
 * has already replaced, which signs the user out later. So give `set`
 * wherever the framework can write cookies, and avoid calling go-auth from
 * places that cannot (React Server Components) unless a stale read is fine.
 */
export interface CookieAdapter {
  /** The incoming request's `Cookie` header (or `null` when it has none). */
  get(): string | null | undefined | Promise<string | null | undefined>;
  /** Receives each `Set-Cookie` header go-auth sent, to relay to the browser. */
  set?: ((setCookies: string[]) => void | Promise<void>) | undefined;
}

export interface TransportConfig {
  /**
   * Where go-auth is mounted: a path on the current origin such as `"/api"`
   * (a frontend proxy) or an absolute origin such as
   * `"https://api.example.com"`. Server-side code needs an absolute URL.
   */
  baseUrl: string;
  /** Replaces the global `fetch`. Called as a plain function, so `window.fetch` works as is. */
  fetch?: FetchLike | undefined;
  /** Fetch credentials mode. Default `"include"`, which cookie sessions need. */
  credentials?: RequestCredentials | undefined;
  /**
   * The `cache` mode sent with every request. Default `"no-store"`: auth
   * responses must never come from an HTTP cache. Pass `null` to omit the
   * field for runtimes that reject it.
   */
  cache?: RequestCache | null | undefined;
  /** Extra headers for every request, or a function evaluated per request. */
  headers?: HeadersInit | (() => HeadersInit | Promise<HeadersInit>) | undefined;
  /** Server-side cookie forwarding and `Set-Cookie` relay; see {@link CookieAdapter}. */
  cookies?: CookieAdapter | undefined;
  /**
   * The browser origin to send as `Origin` from a server-side client. go-auth
   * checks it on writes; browsers set it themselves and ignore this.
   */
  origin?: string | undefined;
  /** Called before every request, including the CSRF bootstrap. */
  onRequest?: ((ctx: RequestContext) => void | Promise<void>) | undefined;
  /** Called after every response, including error responses. */
  onResponse?: ((ctx: ResponseContext) => void | Promise<void>) | undefined;
  /**
   * Milliseconds to wait for go-auth's answer before giving up with a
   * `GoAuthNetworkError`, so a server that hangs cannot leave the app loading
   * forever. Default `15000`; `0` waits as long as `fetch` does.
   */
  timeout?: number | undefined;
}

/** Options every endpoint method accepts as its last argument. */
export interface RequestOptions {
  /** Aborts the request; the promise rejects with the abort reason. */
  signal?: AbortSignal | undefined;
  /** Headers for this request only; they override the client-wide ones. */
  headers?: HeadersInit | undefined;
  /**
   * Extra `fetch` init fields for this request, such as Next.js's
   * `{ next: { tags } }`. `method`, `headers`, `body` and `signal` are the SDK's.
   */
  fetchOptions?: (Omit<RequestInit, "method" | "headers" | "body" | "signal"> & Record<string, unknown>) | undefined;
}

/**
 * A query parameter value. `undefined`, `null` and `""` leave the parameter
 * out; a list is sent as one comma-separated value (`eventType=a,b`), the
 * form go-auth reads.
 */
export type QueryValue = string | number | boolean | null | undefined | readonly (string | number | boolean)[];

/** A request to send through the client: CSRF, cookies, errors and session handling included. */
export interface RequestSpec extends RequestOptions {
  method: HttpMethod;
  /**
   * Path below the base URL with parameters already encoded, such as
   * `/auth/orgs/abc`, or an absolute `http(s)://` URL. The CSRF token,
   * session context header and forwarded cookies go only to go-auth's own
   * origin (the base URL's); a URL on another origin is fetched without them.
   */
  path: string;
  query?: Record<string, QueryValue> | undefined;
  body?: unknown;
  /** Sent as `If-Match` for writes guarded by optimistic concurrency. */
  revision?: number | undefined;
  /** The optional feature that mounts this route; used to report disabled features. */
  feature?: Feature | undefined;
}

/** Emitted for every failed request. */
export interface RequestErrorEvent {
  readonly method: HttpMethod;
  readonly path: string;
  readonly error: GoAuthError | GoAuthNetworkError;
}

/**
 * Emitted after a go-auth write succeeds, so data that depends on it can be
 * refetched: `orgs.create` changes the org list, `orgs.members.remove` an
 * org's members, and so on. `endpoint` is the method's dotted name. Also
 * emitted when a write fails with `revision_mismatch`: someone else changed
 * the data, so it is stale either way.
 *
 * `goAuth.request({ ..., changes })` emits it too, with `endpoint`
 * `"request"`, `input` `{ method, path }`, and the keys it was given.
 */
export interface ChangedEvent {
  /** The method's dotted name, or `"request"` for `goAuth.request`. */
  readonly endpoint: string;
  /** The method's input, such as `{ orgId }`. */
  readonly input: Readonly<Record<string, unknown>>;
  /** The cache keys `goAuth.request` was told the write changes; only set by it. */
  readonly changes?: readonly ResourceKey[] | undefined;
}

export interface TransportEvents {
  requestError: RequestErrorEvent;
  changed: ChangedEvent;
}
