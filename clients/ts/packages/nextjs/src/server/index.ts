/**
 * `@go-auth/nextjs/server`: go-auth in Next.js server code.
 *
 * `createGoAuthServer(options)` returns, for the request being handled:
 *
 * - `getSession()`: who is signed in, in a server component (read-only).
 * - `requireSession()`: the same, redirecting signed-out visitors to sign in.
 * - `initialState()`: the session for `<GoAuthProvider initialState>`.
 * - `readOnlyClient()`: the client for reads in a server component.
 * - `client()`: the full client, in server actions and route handlers.
 * - `proxy(...)`: the `proxy.ts` function that refreshes sessions and
 *   protects pages.
 *
 * Everything from `@go-auth/ssr` (and so `@go-auth/client`) is re-exported.
 */
import "server-only";
import { cache } from "react";
import { cookies, headers } from "next/headers.js";
import { redirect } from "next/navigation";
import { NextResponse, type NextRequest } from "next/server.js";
import {
  createReadOnlyClient,
  createServerClient,
  getSession,
  initialStateOf,
  refreshSession,
  safeRedirect,
  type FeatureFlags,
  type GoAuthConfig,
  type HeadersLike,
  type InitialAuthState,
  type ReadOnlyOptions,
  type ServerSession,
} from "@go-auth/ssr";
import { PATH_HEADER, RETURN_TO_PARAM, signInHref, underPath } from "../paths.js";
import { nextCookieOf } from "./cookies.js";
import { seal, SESSION_HEADER, unseal } from "./handoff.js";
import { cookiesWritable } from "./phase.js";

export * from "@go-auth/ssr";
export { PATH_HEADER, RETURN_TO_PARAM, signInHref } from "../paths.js";

/** {@link createGoAuthServer}'s options. */
export type GoAuthServerOptions<F extends FeatureFlags = {}, C extends GoAuthConfig | undefined = undefined> = Omit<
  ReadOnlyOptions<F, C>,
  "baseUrl" | "clientIp"
> & {
  /**
   * Where go-auth's API is, as the browser client has it. A path (`/api`,
   * go-auth mounted in this Next.js app, by a Go route handler or a
   * rewrite) is resolved against {@link serverOrigin}; a full URL is used
   * as is.
   */
  baseUrl: string;
  /**
   * The origin this server reaches its own routes at, for a path
   * `baseUrl`. Default: `http://localhost:` + `PORT` (else 3000). Never
   * taken from the request's `Host` header, which the visitor controls.
   */
  serverOrigin?: string | undefined;
  /** The sign-in page signed-out visitors are sent to. Default: `/login`. */
  signInPath?: string | undefined;
  /**
   * The visitor's IP address from the request headers, sent to go-auth as
   * `X-Forwarded-For` so its rate limits count each visitor apart. Read it
   * from a header your host or proxy sets (and overwrites), never one the
   * visitor can send; go-auth reads it only from a trusted proxy (list this
   * server in its `TrustedProxies`). Default: none.
   */
  clientIp?: ((headers: HeadersLike) => string | undefined) | undefined;
};

/** {@link GoAuthServer.proxy}'s options. */
export interface ProxyOptions {
  /**
   * Pages for signed-in users only (each path and everything under it:
   * `/orgs` covers `/orgs/1`). Anyone else is redirected to the sign-in
   * page with `?next=` set to the page they asked for.
   */
  protect?: readonly string[] | undefined;
  /**
   * Pages for visitors who are not signed in (the sign-in and sign-up
   * pages). A signed-in user is redirected to `?next=`, else
   * {@link afterSignIn}.
   */
  guestOnly?: readonly string[] | undefined;
  /** Where a signed-in user leaves a `guestOnly` page for, without `?next=`. Default: `/`. */
  afterSignIn?: string | undefined;
}

/** What {@link createGoAuthServer} returns: go-auth for the request being handled. */
export interface GoAuthServer<Session, InitialState, ReadClient, WriteClient> {
  /**
   * Who is signed in, for server components. Read-only: it never refreshes
   * a session (see `getSession` in `@go-auth/ssr`), so with {@link proxy}
   * refreshing first it answers `signedIn` or `signedOut`, and without it
   * an expired session reads as `refreshRequired`. Loaded once per request;
   * on a page {@link proxy} ran for, it reuses the session the proxy
   * checked and asks go-auth nothing.
   */
  getSession(): Promise<Session>;
  /**
   * The signed-in session, for a page only signed-in users may see. Anyone
   * else is redirected to the sign-in page, with `?next=` set to this page
   * when {@link proxy} runs for it (or to `returnTo`). A `refreshRequired`
   * session is redirected too: the sign-in page's browser client refreshes
   * it, and `<GuestOnly>` brings the user straight back.
   */
  requireSession(returnTo?: string): Promise<Extract<Session, { status: "signedIn" }>>;
  /**
   * The session for `<GoAuthProvider initialState={...}>`, so the browser
   * starts settled. Pass the Promise as it is (the provider waits for it), or
   * await it in an async server component; either way below a `<Suspense>`.
   */
  initialState(): Promise<InitialState>;
  /**
   * The client for reads in a server component: organizations, access,
   * your own API through `request(...)`. Writes are rejected.
   *
   * One client per request (React's `cache`), and identical reads through
   * it go to go-auth once: the layout and the page may both call
   * `orgs.list({ limit: 100 })` without a shared helper. Reads with
   * different parameters are separate requests.
   *
   * For server components only. In a server action or route handler,
   * where `cache` does not apply, each call creates a new client; one kept
   * across a write (through {@link client}) answers a repeated read with
   * what it read before the write. Use {@link client} there.
   */
  readOnlyClient(): Promise<ReadClient>;
  /**
   * The full client, for server actions and route handlers: it sends the
   * visitor's cookies and stores every cookie go-auth answers with through
   * Next.js's `cookies()`. Server components cannot set cookies: use
   * {@link readOnlyClient} there.
   *
   * Called while a page renders, it rejects before sending anything: any
   * request may refresh the session and rotate its refresh token, and the
   * new cookie could not reach the browser.
   */
  client(): Promise<WriteClient>;
  /**
   * The function `proxy.ts` exports. On each page request it refreshes an
   * expired session (sending the new cookies to the browser and to the page
   * being rendered), redirects signed-out visitors away from `protect`ed
   * pages and signed-in users away from `guestOnly` ones.
   *
   * ```ts
   * // proxy.ts
   * export const proxy = goAuthServer.proxy({ protect: ["/orgs"], guestOnly: ["/login", "/register"] });
   * export const config = { matcher: ["/((?!api|_next/static|_next/image|favicon.ico).*)"] };
   * ```
   *
   * Requests to go-auth's own path (`baseUrl`) are passed through untouched.
   * If go-auth cannot be reached, the request continues unchanged and the
   * page's own session check reports the failure.
   */
  proxy(options?: ProxyOptions): (request: NextRequest) => Promise<NextResponse>;
}

type Read<F extends FeatureFlags, C extends GoAuthConfig | undefined> = ReturnType<typeof createReadOnlyClient<F, C>>;
type Write<F extends FeatureFlags, C extends GoAuthConfig | undefined> = ReturnType<typeof createServerClient<F, C>>;
type SessionOf<F extends FeatureFlags, C extends GoAuthConfig | undefined> = Awaited<ReturnType<typeof getSession<F, C>>>;

/**
 * go-auth for a Next.js app's server code. Create it once, in a module the
 * server imports, with the options the browser client has:
 *
 * ```ts
 * // lib/go-auth-server.ts
 * import { createGoAuthServer } from "@go-auth/nextjs/server";
 * import { goAuthConfig } from "@/go-auth.config";
 *
 * export const goAuthServer = createGoAuthServer({ baseUrl: "/api", config: goAuthConfig });
 * ```
 *
 * Every method works on the request being handled (through `headers()` and
 * `cookies()` from `next/headers`), so the one module-level object is safe
 * to share between requests: nothing about a visitor is kept in it.
 */
export function createGoAuthServer<const F extends FeatureFlags = {}, const C extends GoAuthConfig | undefined = undefined>(
  options: GoAuthServerOptions<F, C>,
): GoAuthServer<SessionOf<F, C>, InitialAuthState<SessionUser<SessionOf<F, C>>> | undefined, Read<F, C>, Write<F, C>> {
  const { signInPath = "/login", serverOrigin, clientIp, baseUrl, ...rest } = options;
  const apiUrl = resolveBaseUrl(baseUrl, serverOrigin);
  // go-auth's own path on this site (`/api`), which proxy must leave alone.
  const apiPath = baseUrl.startsWith("/") ? new URL(apiUrl).pathname : undefined;
  const optionsFor = (incoming: HeadersLike) => {
    const ip = clientIp?.(incoming);
    return { ...rest, baseUrl: apiUrl, ...(ip ? { clientIp: ip } : {}) } as ReadOnlyOptions<F, C>;
  };

  // React's cache: one session load per request, however many server
  // components ask for it.
  const session = cache(async (): Promise<SessionOf<F, C>> => {
    const incoming = await headers();
    // The session proxy.ts checked for this request, when it ran.
    const handed = await unseal(incoming.get(SESSION_HEADER), incoming.get("cookie"));
    if (handed) return handed as SessionOf<F, C>;
    return getSession<F, C>(incoming, optionsFor(incoming));
  });

  // One read-only client per request, so its deduplicated reads are shared
  // by every server component of the render.
  const reader = cache(async (): Promise<Read<F, C>> => {
    const incoming = await headers();
    return createReadOnlyClient<F, C>(incoming, { ...optionsFor(incoming), dedupe: true });
  });

  return {
    getSession: session,

    async requireSession(returnTo) {
      const result = await session();
      if (result.status === "signedIn") return result as Extract<SessionOf<F, C>, { status: "signedIn" }>;
      redirect(signInHref(signInPath, returnTo ?? (await headers()).get(PATH_HEADER)));
    },

    async initialState() {
      return initialStateOf(await session()) as InitialAuthState<SessionUser<SessionOf<F, C>>> | undefined;
    },

    readOnlyClient: reader,

    async client() {
      if (cookiesWritable() === false) throw new Error(RENDER_CLIENT);
      const incoming = await headers();
      const jar = await cookies();
      return createServerClient<F, C>(incoming, {
        ...optionsFor(incoming),
        setCookie: (lines) => {
          for (const line of lines) {
            const cookie = nextCookieOf(line);
            if (!cookie) continue;
            try {
              jar.set(cookie);
            } catch (err) {
              // Where the phase check could not tell: say what happened.
              throw new Error(`${RENDER_CLIENT} go-auth's ${cookie.name} cookie was not stored.`, { cause: err });
            }
          }
        },
      });
    },

    proxy({ protect = [], guestOnly = [], afterSignIn = "/" } = {}) {
      return async (request) => {
        const { pathname, search, searchParams } = request.nextUrl;
        if (apiPath !== undefined && underPath(pathname, apiPath)) return NextResponse.next();

        const setCookies: string[] = [];
        let result: Awaited<ReturnType<typeof refreshSession<F, C>>>;
        try {
          result = await refreshSession<F, C>(request, {
            ...optionsFor(request.headers),
            setCookie: (lines) => void setCookies.push(...lines),
          });
        } catch (err) {
          // go-auth unreachable or failing: let the page's own check report it.
          console.error("[go-auth] proxy could not check the session:", err);
          return NextResponse.next();
        }

        const { status, cookie, ...checked } = result;
        const signedIn = status === "signedIn";
        let response: NextResponse;
        if (!signedIn && protect.some((path) => underPath(pathname, path))) {
          response = NextResponse.redirect(new URL(signInHref(signInPath, pathname + search), request.url));
        } else if (signedIn && guestOnly.some((path) => underPath(pathname, path))) {
          response = NextResponse.redirect(new URL(safeRedirect(searchParams.get(RETURN_TO_PARAM), afterSignIn), request.url));
        } else {
          // The page renders with the cookies go-auth just set, not the ones
          // the browser sent (which may hold a token go-auth replaced).
          const forwarded = new Headers(request.headers);
          if (cookie) forwarded.set("cookie", cookie);
          else forwarded.delete("cookie");
          forwarded.set(PATH_HEADER, pathname + search);
          // The session just checked, for the page's getSession(): no second request.
          forwarded.set(SESSION_HEADER, await seal({ status, ...checked }, cookie));
          response = NextResponse.next({ request: { headers: forwarded } });
        }
        for (const line of setCookies) response.headers.append("set-cookie", line);
        return response;
      };
    },
  };
}

type SessionUser<S> = S extends ServerSession<infer U> ? U : never;

const RENDER_CLIENT =
  "@go-auth/nextjs: goAuthServer.client() needs to set cookies, which Next.js allows only in server actions and route handlers, " +
  "not while a page renders. go-auth may refresh the session on any request and rotate its refresh token; a cookie that " +
  "cannot reach the browser signs the user out later. Read in server components with goAuthServer.readOnlyClient().";

function resolveBaseUrl(baseUrl: string, serverOrigin: string | undefined): string {
  if (!baseUrl.startsWith("/")) return baseUrl;
  const origin = serverOrigin ?? `http://localhost:${process.env.PORT || 3000}`;
  return new URL(baseUrl, origin).toString().replace(/\/$/, "");
}
