import { GoAuthError, GoAuthNetworkError } from "../errors.js";
import { Emitter } from "../events.js";
import { CookieJar } from "./cookie-jar.js";
import { CSRF_HEADER, CsrfToken, SAFE_METHODS } from "./csrf.js";
import { startDeadline, type Deadline } from "./deadline.js";
import { decode, peekEnvelope, toError } from "./decode.js";
import type { FetchLike, HttpMethod, QueryValue, RequestSpec, TransportConfig, TransportEvents } from "./types.js";
import { assertResolvable, buildUrl, sameOrigin } from "./url.js";

export type * from "./types.js";

const DEFAULT_TIMEOUT_MS = 15_000;
const SESSION_CONTEXT_HEADER = "X-GoAuth-Session";

/**
 * Sends requests to go-auth: cookies, CSRF bootstrap and rotation, the admin
 * session context header, revisions, and error decoding. One instance per
 * client; nothing is shared between instances.
 */
export class Transport {
  /** Every failed request, for the auth store and any other listener. */
  readonly events = new Emitter<TransportEvents>();
  private readonly config: TransportConfig;
  private readonly base: string;
  private readonly timeoutMs: number;
  private readonly sessionContext: "admin" | undefined;
  private readonly fetchFn: FetchLike;
  private readonly jar: CookieJar;
  private readonly csrf: CsrfToken;

  /**
   * `csrfCookie` is go-auth's CSRF cookie name (`BrowserConfig.Cookies.CSRFName`,
   * or `AdminCSRFName` for the admin client); default go-auth's own.
   */
  constructor(config: TransportConfig, sessionContext?: "admin", csrfCookie?: string) {
    if (typeof config.baseUrl !== "string") {
      throw new TypeError("@go-auth/client: baseUrl is required");
    }
    this.config = config;
    this.base = config.baseUrl.replace(/\/+$/, "");
    this.timeoutMs = config.timeout === undefined ? DEFAULT_TIMEOUT_MS : Math.max(0, config.timeout);
    this.sessionContext = sessionContext;
    const custom = config.fetch;
    // Never call a user-supplied fetch as a method: `window.fetch` throws
    // "Illegal invocation" when `this` is not the window.
    this.fetchFn = custom ? (input, init) => custom(input, init) : (input, init) => globalThis.fetch(input, init);
    // A custom fetch may keep its own cookie jar; only a server's global fetch loses Set-Cookie.
    this.jar = new CookieJar(config.cookies, () => !config.fetch && typeof document === "undefined");
    const cookieName = csrfCookie ?? (sessionContext === "admin" ? "_goauth_admin_csrf" : "_csrf");
    this.csrf = new CsrfToken(
      () => this.requestCsrfToken(),
      async () => (config.cookies ? (await this.jar.cookies()).get(cookieName) : undefined),
    );
  }

  /**
   * The base URL without trailing slashes: `"/api/"` and `"/api"` are the same
   * backend, so they must give the same cache key and cross-tab channel.
   */
  get baseUrl(): string {
    return this.base;
  }

  /** Absolute or base-relative URL for a path, with an optional query string. */
  url(path: string, query?: Record<string, QueryValue>): string {
    return buildUrl(this.base, path, query);
  }

  /**
   * Forgets the cached CSRF token so the next write bootstraps a new one.
   * The token is bound to the session, so the store calls this when another
   * tab signs in or out.
   */
  resetCsrf(): void {
    this.csrf.reset();
  }

  /**
   * Sends `spec` and decodes the answer. `handled` lists error codes the
   * caller recovers from itself: they reject as usual but emit no
   * `requestError`, so listeners (a toast, logging) never see them.
   */
  async request<T>(spec: RequestSpec, handled?: ReadonlySet<string>): Promise<T> {
    const deadline = this.deadline(spec.signal);
    const timed: RequestSpec = deadline ? { ...spec, signal: deadline.signal } : spec;
    try {
      const res = this.isWrite(spec.method, this.url(spec.path))
        ? await this.csrf.send(timed.signal, (token) => this.send(timed, token))
        : await this.send(timed, undefined);
      return await decode<T>(res, spec);
    } catch (caught) {
      const err = deadline?.timedOut() ? this.timeoutError(spec, caught) : caught;
      const recovered = err instanceof GoAuthError && handled?.has(err.code) === true;
      if ((err instanceof GoAuthError || err instanceof GoAuthNetworkError) && !recovered) {
        this.events.emit("requestError", { method: spec.method, path: spec.path, error: err });
      }
      throw err;
    } finally {
      deadline?.clear();
    }
  }

  /**
   * `fetch`, with go-auth's handling for requests to go-auth's origin: the
   * CSRF token on writes (requested once, renewed and the request sent again
   * when go-auth rejects a stale one), the admin session header, forwarded
   * cookies and `Set-Cookie` relay on a server, `Origin`, and a session-lost
   * error signing the store out. The body goes as given (`FormData`, a
   * `Blob`, a string, a stream) and the `Response` comes back unread: no JSON
   * encoding, no error decoding, no throwing on an error status, and no
   * timeout. A URL on another origin is a plain fetch.
   */
  async fetch(input: string | URL | Request, init: RequestInit = {}): Promise<Response> {
    const request = typeof input === "string" || "href" in input ? undefined : input;
    const url = typeof input === "string" ? input : "href" in input ? input.href : input.url;
    const method = (init.method ?? request?.method ?? "GET").toUpperCase() as HttpMethod;
    assertResolvable(url, !!this.config.fetch, "fetch");
    let body: BodyInit | null | undefined = init.body;
    if (body === undefined && request && request.body !== null && method !== "GET" && method !== "HEAD") {
      // fetch takes the URL and init apart; a Request's body comes out whole.
      body = await request.blob();
    }
    const headers = new Headers(await this.extraHeaders());
    new Headers(init.headers ?? request?.headers).forEach((value, key) => headers.set(key, value));
    const { headers: _headers, body: _body, ...rest } = init;
    const fields: RequestInit = { ...rest, signal: init.signal ?? request?.signal ?? null };
    if (body !== undefined) fields.body = body;
    for (const key of ["redirect", "integrity", "keepalive", "mode", "referrerPolicy"] as const) {
      if (fields[key] === undefined && request) (fields as Record<string, unknown>)[key] = request[key];
    }
    const attempt = (token: string | undefined) =>
      this.dispatch(method, url, new Headers(headers), fields, token, request?.credentials);
    try {
      // A stream can be read once; anything else can be sent again.
      const res = this.isWrite(method, url)
        ? await this.csrf.send(fields.signal ?? undefined, attempt, !isStream(body))
        : await attempt(undefined);
      if (this.isOwn(url) && !res.ok) {
        const envelope = await peekEnvelope(res);
        if (envelope) this.events.emit("requestError", { method, path: url, error: toError(res, { method, path: url }, envelope) });
      }
      return res;
    } catch (err) {
      if (err instanceof GoAuthError || err instanceof GoAuthNetworkError) {
        this.events.emit("requestError", { method, path: url, error: err });
      }
      // Reject the way fetch does: with fetch's own error, not the SDK's.
      throw err instanceof GoAuthNetworkError && err.cause !== undefined ? err.cause : err;
    }
  }

  /** Whether `url` goes to go-auth's origin, so it may carry go-auth's credentials. */
  private isOwn(url: string): boolean {
    return sameOrigin(url, this.base);
  }

  /** A write to go-auth: it needs the CSRF token. */
  private isWrite(method: HttpMethod, url: string): boolean {
    return !SAFE_METHODS.has(method) && this.isOwn(url);
  }

  /** A signal that aborts after the timeout or with `outer`, whichever comes first. */
  private deadline(outer: AbortSignal | undefined): Deadline | undefined {
    return this.timeoutMs > 0 ? startDeadline(this.timeoutMs, outer) : undefined;
  }

  private timeoutError(spec: RequestSpec, cause: unknown): GoAuthNetworkError {
    const seconds = this.timeoutMs / 1000;
    return new GoAuthNetworkError(
      `The go-auth server did not answer within ${seconds}s (${spec.method} ${this.url(spec.path, spec.query)})`,
      { cause, timedOut: true },
    );
  }

  /** `GET /auth/csrf-token`, with a deadline of its own: every waiting write shares it. */
  private async requestCsrfToken(): Promise<string> {
    const deadline = this.deadline(undefined);
    const spec: RequestSpec = { method: "GET", path: "/auth/csrf-token", signal: deadline?.signal };
    let body: { token?: unknown };
    let res: Response;
    try {
      res = await this.send(spec, undefined);
      body = await decode<{ token?: unknown }>(res, spec);
    } catch (err) {
      throw deadline?.timedOut() ? this.timeoutError(spec, err) : err;
    } finally {
      deadline?.clear();
    }
    if (!body || typeof body.token !== "string" || body.token === "") {
      throw new GoAuthError({
        code: "unexpected_response",
        status: res.status,
        method: spec.method,
        path: spec.path,
        message: "GET /auth/csrf-token returned no token",
      });
    }
    return body.token;
  }

  private async send(spec: RequestSpec, csrfToken: string | undefined): Promise<Response> {
    const url = this.url(spec.path, spec.query);
    assertResolvable(url, !!this.config.fetch, "request", this.base);
    const headers = new Headers(await this.extraHeaders());
    if (spec.headers) new Headers(spec.headers).forEach((value, key) => headers.set(key, value));
    headers.set("Accept", "application/json");
    if (spec.body !== undefined) headers.set("Content-Type", "application/json");
    if (spec.revision !== undefined) headers.set("If-Match", `"${spec.revision}"`);
    const init: RequestInit = { ...spec.fetchOptions };
    if (spec.body !== undefined) init.body = JSON.stringify(spec.body);
    if (spec.signal) init.signal = spec.signal;
    return this.dispatch(spec.method, url, headers, init, csrfToken);
  }

  /**
   * Sends one request: go-auth's credentials for its own origin, the hooks,
   * then the CSRF token and cookies go-auth sent back. `otherCredentials` is
   * the `credentials` for another origin when the caller's init has none.
   */
  private async dispatch(
    method: HttpMethod,
    url: string,
    headers: Headers,
    fields: RequestInit,
    csrfToken: string | undefined,
    otherCredentials?: RequestCredentials,
  ): Promise<Response> {
    const own = this.isOwn(url);
    // go-auth's credentials never go to another origin.
    if (own) {
      if (csrfToken) headers.set(CSRF_HEADER, csrfToken);
      if (this.sessionContext) headers.set(SESSION_CONTEXT_HEADER, this.sessionContext);
      if (this.config.origin) headers.set("Origin", this.config.origin);
      const cookie = await this.jar.header();
      if (cookie) headers.set("Cookie", cookie);
    }

    await this.config.onRequest?.({ method, url, headers });

    const init: RequestInit = { ...fields, method, headers };
    // Another origin gets fetch's own default, not go-auth's cookie policy.
    init.credentials ??= own ? (this.config.credentials ?? "include") : (otherCredentials ?? "same-origin");
    const cache = this.config.cache === undefined ? "no-store" : this.config.cache;
    if (cache !== null && init.cache === undefined) init.cache = cache;

    let res: Response;
    try {
      res = await this.fetchFn(url, init);
    } catch (err) {
      if (init.signal?.aborted || (err instanceof Error && err.name === "AbortError")) throw err;
      throw new GoAuthNetworkError(`Could not reach the go-auth server (${method} ${url})`, { cause: err });
    }

    if (own) {
      const rotated = res.headers.get(CSRF_HEADER);
      if (rotated) this.csrf.rotate(rotated);
      await this.jar.receive(res);
    }

    if (this.config.onResponse) {
      await this.config.onResponse({ method, url, response: res.clone() });
    }
    return res;
  }

  private async extraHeaders(): Promise<HeadersInit | undefined> {
    const h = this.config.headers;
    return typeof h === "function" ? await h() : h;
  }
}

/** A body fetch reads as it sends, so it cannot be sent twice. */
function isStream(body: unknown): boolean {
  return typeof body === "object" && body !== null && typeof (body as { getReader?: unknown }).getReader === "function";
}
