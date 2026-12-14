/**
 * The machinery behind the app helpers (`index.ts`) and the admin helpers
 * (`admin.ts`): both run the same logic over a different client and cookie
 * names. Not exported from the package.
 */
import {
  isGoAuthError,
  type CurrentUser,
  type FetchLike,
  type GoAuthConfig,
  type InitialAuthState,
  type MeResponse,
  type Session,
  type TransportConfig,
} from "@go-auth/client";
import { applySetCookies, parseCookieHeader } from "@go-auth/client/cookies";
import { dedupeReads } from "./dedupe.js";

/** Anything that reads request headers: a Fetch `Headers`, or Next.js's `headers()`. */
export interface HeadersLike {
  get(name: string): string | null;
}

/** The incoming request: a Fetch `Request` (or anything with `headers`), or its headers alone. */
export type IncomingRequest = HeadersLike | { readonly headers: HeadersLike; readonly url?: string | undefined };

/**
 * go-auth's cookie names, when the backend renamed them (`BrowserConfig.Name` /
 * `RefreshName`) and the client has no generated `config` (which carries them).
 */
export interface CookieNames {
  /** Default `goauth_session` (admin: `goauth_admin_session`). */
  session?: string | undefined;
  /** Default `goauth_refresh` (admin: `goauth_admin_refresh`). */
  refresh?: string | undefined;
}

/** Where go-auth's `Set-Cookie` headers go: the response's `Headers`, or a function. */
export type SetCookieSink = Headers | ((setCookies: string[]) => void | Promise<void>);

/** The options every helper adds to the client's own. */
export interface ForwardingOptions {
  /**
   * The visitor's IP address, sent as `X-Forwarded-For`. Without it go-auth
   * sees every visitor as this server and rate-limits them together. go-auth
   * reads it only from a trusted proxy: list this server in its
   * `TrustedProxies`. Take the IP from your platform (a header your proxy or
   * host sets), never from a header the visitor can send.
   */
  clientIp?: string | undefined;
}

/** The read-only helpers' extra options. */
export interface ReadOnlyExtras extends ForwardingOptions {
  /**
   * go-auth's cookie names. Default: the generated `config`'s, else go-auth's
   * defaults. Only needed without a config when the backend renamed them.
   */
  cookieNames?: CookieNames | undefined;
}

/** The read-only clients' extra options. */
export interface ReadOnlyClientExtras extends ReadOnlyExtras {
  /**
   * Send each distinct read once: an identical later call (same method,
   * path, query and headers) gets a copy of the first one's answer, so
   * several components asking for the same data cost one request. Default
   * `false`.
   *
   * The answers are kept for the client's life, so turn it on only for a
   * client that lives for one request in which nothing is written, such as
   * one server render: a write made through another client in between is not
   * seen by a repeated read.
   */
  dedupe?: boolean | undefined;
}

/** The cookie-writing helpers' extra options. */
export interface WritingExtras extends ForwardingOptions {
  /**
   * Where go-auth's `Set-Cookie` headers go: the `Headers` of the response
   * you return (each is appended), or a function. Required: a refreshed
   * session rotates its refresh token, and the browser must receive the
   * new one or it is signed out later.
   */
  setCookie: SetCookieSink;
  /**
   * The browser origin go-auth checks on writes. Default: the request's
   * `Origin` header, else the origin of the request URL. Set it when this
   * server sees an internal URL (behind a proxy).
   */
  origin?: string | undefined;
}

/** Who is signed in, as `getSession` found out. */
export type ServerSession<U = CurrentUser> =
  | { readonly status: "signedIn"; readonly user: CurrentUser<U>; readonly session: Session | null }
  | {
      /**
       * - `signedOut`: no session.
       * - `refreshRequired`: the session needs a refresh, which only code that
       *   can write cookies may do (middleware with `refreshSession`, a route
       *   handler, or the browser client). Not the same as signed out: do not
       *   redirect to sign-in.
       * - `verificationRequired`: signed in, but the email address must be
       *   verified first.
       */
      readonly status: "signedOut" | "refreshRequired" | "verificationRequired";
      readonly user: null;
      readonly session: null;
    };

/** Who is signed in after `refreshSession`, and the `Cookie` header the rest of this request should use. */
export type RefreshedSession<U = CurrentUser> = (
  | { readonly status: "signedIn"; readonly user: CurrentUser<U>; readonly session: Session | null }
  | { readonly status: "signedOut" | "verificationRequired"; readonly user: null; readonly session: null }
) & {
  /**
   * The request's `Cookie` header with go-auth's new cookies applied (`null`
   * when none are left). Code later in this request (the page a middleware
   * hands over to) must read the session with it, not with the cookies the
   * browser sent, which may hold a token go-auth just replaced.
   */
  readonly cookie: string | null;
};

/** How one kind of session (the app's, the admin panel's) is reached. */
export interface Flavor {
  /** The client factory: `createGoAuthClient` or `createGoAuthAdminClient`. */
  create(config: object): SessionClient;
  /** go-auth's default cookie names. */
  cookies: { session: string; refresh: string };
  /** The names a generated config reports for this kind of session. */
  configCookies(config: GoAuthConfig | undefined): { session?: string | undefined; refresh?: string | undefined };
  /** The read-only and the cookie-writing client functions, for error messages. */
  readOnlyName: string;
  writerName: string;
}

interface SessionClient {
  getSession(): Promise<MeResponse<unknown>>;
  dispose(): void;
}

/** The client options the helpers pass through; only these are read here. */
interface Options {
  baseUrl?: string;
  fetch?: FetchLike | undefined;
  headers?: TransportConfig["headers"];
  onRequest?: TransportConfig["onRequest"];
  config?: GoAuthConfig | undefined;
}

/** The session and refresh cookie names: the options', the config's, then go-auth's defaults. */
function namesOf(flavor: Flavor, options: ReadOnlyExtras & Options): { session: string; refresh: string } {
  const fromConfig = flavor.configCookies(options.config);
  return {
    session: options.cookieNames?.session ?? fromConfig.session ?? flavor.cookies.session,
    refresh: options.cookieNames?.refresh ?? fromConfig.refresh ?? flavor.cookies.refresh,
  };
}

const SIGNED_OUT = Object.freeze({ status: "signedOut", user: null, session: null } as const);
const REFRESH_REQUIRED = Object.freeze({ status: "refreshRequired", user: null, session: null } as const);
const VERIFICATION_REQUIRED = Object.freeze({ status: "verificationRequired", user: null, session: null } as const);

/** Codes for a session that a refresh can still replace (an expired or just-rotated token). */
const REFRESHABLE = new Set(["session_expired", "unauthorized"]);
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

export function readOnlyClient<T>(flavor: Flavor, request: IncomingRequest, options: ReadOnlyClientExtras & Options): T {
  const { cookieNames: _names, clientIp, headers, onRequest, dedupe, ...config } = options;
  const incoming = headersOf(request);
  const name = namesOf(flavor, options).session;
  const token = parseCookieHeader(incoming.get("cookie")).get(name);
  // A path baseUrl with the global fetch fails in the transport with a message
  // that says why; wrapping fetch would skip that check.
  const fetchFn = config.fetch ?? (isAbsolute(config.baseUrl) ? (input: string, init: RequestInit) => globalThis.fetch(input, init) : undefined);
  return flavor.create({
    ...config,
    ...(dedupe && fetchFn ? { fetch: dedupeReads(fetchFn) } : {}),
    crossTab: false,
    headers: forwarded(incoming, clientIp, headers),
    cookies: {
      // The session cookie alone: without the refresh cookie go-auth cannot
      // rotate a token this client could not deliver to the browser.
      get: () => (token ? `${name}=${token}` : null),
      // Reads set no cookies a later request needs; drop them rather than warn.
      set: () => {},
    },
    onRequest: async (ctx: Parameters<NonNullable<TransportConfig["onRequest"]>>[0]) => {
      if (!SAFE_METHODS.has(ctx.method)) {
        throw new Error(
          `@go-auth/ssr: ${flavor.readOnlyName} cannot send ${ctx.method} requests (${ctx.url}). ` +
            `Write from code that can set cookies, with ${flavor.writerName}.`,
        );
      }
      await onRequest?.(ctx);
    },
  }) as T;
}

export function serverClient<T>(flavor: Flavor, request: IncomingRequest, options: WritingExtras & Options): T {
  const { setCookie, origin, clientIp, headers, ...config } = options;
  const incoming = headersOf(request);
  return flavor.create({
    ...config,
    crossTab: false,
    origin: origin ?? incoming.get("origin") ?? originOf(request),
    headers: forwarded(incoming, clientIp, headers),
    cookies: { get: () => incoming.get("cookie"), set: sinkOf(setCookie) },
  }) as T;
}

export async function readSession(flavor: Flavor, request: IncomingRequest, options: ReadOnlyExtras & Options): Promise<ServerSession<unknown>> {
  const cookies = parseCookieHeader(headersOf(request).get("cookie"));
  const names = namesOf(flavor, options);
  const canRefresh = Boolean(cookies.get(names.refresh));
  if (!cookies.get(names.session)) return canRefresh ? REFRESH_REQUIRED : SIGNED_OUT;

  const client = readOnlyClient<SessionClient>(flavor, request, options);
  try {
    return signedIn(await client.getSession());
  } catch (err) {
    const status = endedStatus(err);
    if (status === "refreshable") return canRefresh ? REFRESH_REQUIRED : SIGNED_OUT;
    if (status === "ended") return SIGNED_OUT;
    throw err;
  } finally {
    client.dispose();
  }
}

export async function refresh(
  flavor: Flavor,
  request: IncomingRequest,
  options: WritingExtras & ReadOnlyExtras & Options,
): Promise<RefreshedSession<unknown>> {
  const { cookieNames: _names, setCookie, ...rest } = options;
  const incoming = headersOf(request).get("cookie");
  const cookies = parseCookieHeader(incoming);
  const names = namesOf(flavor, options);
  if (!cookies.get(names.session) && !cookies.get(names.refresh)) {
    return { ...SIGNED_OUT, cookie: incoming };
  }

  const set: string[] = [];
  const relay = sinkOf(setCookie);
  const client = serverClient<SessionClient>(flavor, request, {
    ...rest,
    setCookie: async (lines) => {
      set.push(...lines);
      await relay(lines);
    },
  });
  try {
    // go-auth refreshes an expired session on this request by itself, and
    // the rotated cookies go to `setCookie`.
    const result = signedIn(await client.getSession());
    return { ...result, cookie: applySetCookies(incoming, set) } as RefreshedSession<unknown>;
  } catch (err) {
    if (endedStatus(err) !== undefined) return { ...SIGNED_OUT, cookie: applySetCookies(incoming, set) };
    throw err;
  } finally {
    client.dispose();
  }
}

/**
 * The client's `initialState` for a {@link ServerSession}, so the browser
 * starts settled without loading the session again. `undefined` for
 * `refreshRequired` and `verificationRequired`: the browser client loads
 * those itself (and refreshes the session if it can).
 */
export function initialStateOf<U>(result: ServerSession<U> | RefreshedSession<U>): InitialAuthState<U> | undefined {
  if (result.status === "signedIn") return { user: result.user, session: result.session };
  if (result.status === "signedOut") return { user: null };
  return undefined;
}

function signedIn(me: MeResponse<unknown>): ServerSession<unknown> {
  if (me.step === "verify_email") return VERIFICATION_REQUIRED;
  return { status: "signedIn", user: { ...(me.user as object), hasPassword: me.hasPassword } as CurrentUser<unknown>, session: me.session };
}

/** Whether an error says the session is over: `refreshable` when a refresh may still save it. */
function endedStatus(err: unknown): "refreshable" | "ended" | undefined {
  if (!isGoAuthError(err)) return undefined;
  // A banned user, a revoked session, ... are signed out for good.
  if (err.status === 401) return REFRESHABLE.has(err.code) ? "refreshable" : "ended";
  if (err.code === "user_banned") return "ended";
  return undefined;
}

function sinkOf(sink: SetCookieSink): (setCookies: string[]) => void | Promise<void> {
  if (typeof sink === "function") return sink;
  return (setCookies) => {
    for (const cookie of setCookies) sink.append("set-cookie", cookie);
  };
}

function isAbsolute(baseUrl: string | undefined): boolean {
  return typeof baseUrl === "string" && /^https?:\/\//i.test(baseUrl);
}

function headersOf(request: IncomingRequest): HeadersLike {
  return typeof (request as HeadersLike).get === "function" ? (request as HeadersLike) : (request as { headers: HeadersLike }).headers;
}

function originOf(request: IncomingRequest): string | undefined {
  const url = (request as { url?: string | undefined }).url;
  if (typeof url !== "string") return undefined;
  try {
    return new URL(url).origin;
  } catch {
    return undefined;
  }
}

/** The visitor's User-Agent (go-auth records it on sessions) and IP, then the caller's own headers. */
function forwarded(incoming: HeadersLike, clientIp: string | undefined, own: TransportConfig["headers"]): () => Promise<Headers> {
  return async () => {
    const result = new Headers();
    const userAgent = incoming.get("user-agent");
    if (userAgent) result.set("User-Agent", userAgent);
    if (clientIp) result.set("X-Forwarded-For", clientIp);
    const extra = typeof own === "function" ? await own() : own;
    if (extra) new Headers(extra).forEach((value, name) => result.set(name, value));
    return result;
  };
}
