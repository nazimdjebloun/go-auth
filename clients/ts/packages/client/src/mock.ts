/** The fake go-auth backend and test fixtures; `@go-auth/client/testing` re-exports them. */
import type { InitialAuthState } from "./store/index.js";
import type { CurrentUser, MeResponse } from "./types.js";
import type { Organization, Session, User } from "./generated/types.js";
import type { FetchLike } from "./transport/types.js";


/** A request the fake backend received. */
export interface RecordedRequest {
  readonly method: string;
  /** The URL as the client sent it. */
  readonly url: string;
  /** The path below `baseUrl`, such as `/auth/orgs`. */
  readonly path: string;
  readonly search: URLSearchParams;
  readonly headers: Headers;
  /** The JSON body, parsed; the raw body when it is not JSON; `undefined` without one. */
  readonly body: unknown;
}

/** A canned response, or a function that builds one from the request. */
export type MockReply = Response | ((request: RecordedRequest) => Response | Promise<Response>);

export interface MockFetchOptions {
  /**
   * Replies keyed by `"METHOD /path"`, the path below `baseUrl`:
   * `"GET /auth/me"`. An array answers in order, then repeats its last reply.
   */
  routes?: Readonly<Record<string, MockReply | readonly MockReply[]>> | undefined;
  /** The client's `baseUrl`; stripped from request paths before matching. Default `""`. */
  baseUrl?: string | undefined;
  /**
   * What a request without a route gets. `"error"` (default): a `500` with
   * code `mock_unhandled` naming the route, so it shows as a `GoAuthError`.
   * `"throw"`: `fetch` rejects, which the client reports as a network error.
   */
  unmatched?: "error" | "throw" | undefined;
}

export interface MockFetch {
  /** Pass as the client's `fetch`. */
  readonly fetch: FetchLike;
  /** Every request, in order, the CSRF bootstrap included. */
  readonly requests: readonly RecordedRequest[];
  /** Requests other than `GET /auth/csrf-token`. */
  calls(): RecordedRequest[];
  /** Requests no route answered. */
  unmatched(): RecordedRequest[];
  /** How many CSRF tokens the client fetched. */
  csrfBootstraps(): number;
  /** Adds or replaces a route. */
  on(route: string, reply: MockReply | readonly MockReply[]): void;
}

/** A fake go-auth backend: see the module documentation. */
export function mockFetch(options: MockFetchOptions = {}): MockFetch {
  const base = pathOf(options.baseUrl ?? "").replace(/\/+$/, "");
  const requests: RecordedRequest[] = [];
  const missed: RecordedRequest[] = [];
  const queues = new Map<string, MockReply[]>();
  const on = (route: string, reply: MockReply | readonly MockReply[]) => {
    queues.set(normalizeRoute(route), Array.isArray(reply) ? [...(reply as readonly MockReply[])] : [reply as MockReply]);
  };
  for (const [route, reply] of Object.entries(options.routes ?? {})) on(route, reply);
  let csrfCount = 0;
  const isCsrf = (r: RecordedRequest) => r.method === "GET" && r.path === "/auth/csrf-token";

  const fetch: FetchLike = async (input, init) => {
    if (init.signal?.aborted) throw init.signal.reason;
    const url = new URL(input, "http://go-auth.test");
    const path = base && (url.pathname === base || url.pathname.startsWith(`${base}/`)) ? url.pathname.slice(base.length) || "/" : url.pathname;
    const request: RecordedRequest = {
      method: (init.method ?? "GET").toUpperCase(),
      url: input,
      path,
      search: url.searchParams,
      headers: new Headers(init.headers),
      body: bodyOf(init.body),
    };
    requests.push(request);
    const route = `${request.method} ${request.path}`;
    const queue = queues.get(route);
    const reply = queue && queue.length > 0 ? (queue.length > 1 ? queue.shift() : queue[0]) : undefined;
    if (!reply && isCsrf(request)) {
      csrfCount++;
      return json(200, { token: `csrf-${csrfCount}` });
    }
    if (!reply) {
      missed.push(request);
      const message = `mockFetch has no reply for ${route}`;
      if (options.unmatched === "throw") throw new Error(message);
      return apiError(500, "mock_unhandled", message);
    }
    return typeof reply === "function" ? await reply(request) : reply.clone();
  };

  return {
    fetch,
    requests,
    calls: () => requests.filter((r) => !isCsrf(r)),
    unmatched: () => [...missed],
    csrfBootstraps: () => requests.filter(isCsrf).length,
    on,
  };
}

/** A JSON response. */
export function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

/** A go-auth error response: `{ "error": code, "message": message }`. */
export function apiError(status: number, code: string, message: string = code, headers: Record<string, string> = {}): Response {
  return json(status, { error: code, message }, headers);
}

/** A signed-in user, with `overrides` applied. */
export function testUser<U extends User = User>(overrides: Partial<CurrentUser<U>> = {}): CurrentUser<U> {
  return {
    id: "user-1",
    email: "ada@example.com",
    name: "Ada Lovelace",
    role: "user",
    isVerified: true,
    isBanned: false,
    twoFactorEnabled: false,
    orgOwnerCount: 0,
    createdAt: "2026-01-01T00:00:00Z",
    updatedAt: "2026-01-01T00:00:00Z",
    hasPassword: true,
    ...overrides,
  } as CurrentUser<U>;
}

/** A session, with `overrides` applied. */
export function testSession(overrides: Partial<Session> = {}): Session {
  return {
    id: "session-1",
    userId: "user-1",
    isRevoked: false,
    expiresAt: "2099-01-01T00:00:00Z",
    createdAt: "2026-01-01T00:00:00Z",
    ...overrides,
  };
}

/** An organization, with `overrides` applied. */
export function testOrganization(overrides: Partial<Organization> = {}): Organization {
  return {
    id: "org-1",
    name: "Acme",
    slug: "acme",
    ownerCount: 1,
    memberCount: 1,
    createdAt: "2026-01-01T00:00:00Z",
    updatedAt: "2026-01-01T00:00:00Z",
    ...overrides,
  };
}

/** The `GET /auth/me` answer for a signed-in user: `"GET /auth/me": json(200, meResponse())`. */
export function meResponse<U extends User = User>(user: CurrentUser<U> = testUser<U>(), session: Session = testSession({ userId: user.id })): MeResponse<U> {
  const { hasPassword, ...rest } = user;
  return { step: "authenticated", user: rest as unknown as U, session, hasPassword };
}

/** A client's `initialState` for a signed-in user, so a test starts settled without a request. */
export function signedIn<U extends User = User>(user: CurrentUser<U> = testUser<U>(), session: Session = testSession({ userId: user.id })): InitialAuthState<U> {
  return { user, session };
}

/** A client's `initialState` with nobody signed in. */
export function signedOut<U = User>(): InitialAuthState<U> {
  return { user: null };
}

function normalizeRoute(route: string): string {
  const [method = "", ...rest] = route.trim().split(/\s+/);
  return `${method.toUpperCase()} ${rest.join(" ")}`;
}

function pathOf(baseUrl: string): string {
  if (!/^https?:\/\//i.test(baseUrl)) return baseUrl;
  try {
    return new URL(baseUrl).pathname;
  } catch {
    return baseUrl;
  }
}

function bodyOf(body: RequestInit["body"]): unknown {
  if (body === undefined || body === null) return undefined;
  if (typeof body !== "string") return body;
  try {
    return JSON.parse(body);
  } catch {
    return body;
  }
}
