/* eslint-disable @typescript-eslint/no-explicit-any -- the endpoint engine types methods of every endpoint at once: `any` marks a slot any endpoint's types fill (a bivariant wildcard), never an unchecked value. */
import type { Feature } from "../features.js";
import type { HttpMethod } from "../transport/types.js";

/**
 * What go-auth's middleware checks before a route runs, from the OpenAPI
 * document's `x-goauth-permission`:
 * - `scope: "app"` with a `key`: the app permission (`goAuth.access.get()`).
 * - `scope: "app"` with `key: null`: the full-access app role
 *   (`platform_admin`; `isFullAccess`).
 * - `scope: "org"` with a `key`: the org permission in the route's
 *   organization. With org permissions off, go-auth checks the fixed
 *   `fallbackRole` instead.
 * - `scope: "org"` with `key: null`: membership in the route's organization.
 *
 * The handler may check more (a role it is asked to assign, ...); this is the
 * route's own requirement.
 */
export interface EndpointPermission {
  readonly scope: "app" | "org";
  readonly key: string | null;
  /** The fixed org role go-auth requires instead when org permissions are off. */
  readonly fallbackRole?: string | undefined;
}

/** The session a route needs: none, an optional one, one waiting on verification, or a signed-in one. */
export type EndpointAuth = "none" | "optional" | "pending" | "session";

/**
 * One go-auth route as the SDK calls it, generated from the OpenAPI document
 * (`generated/endpoints.ts`). `I` is the input the route takes, `R` what it
 * answers; both exist only in the types.
 */
export interface Endpoint<
  N extends string = string,
  M extends HttpMethod = HttpMethod,
  I = any,
  R = any,
  F extends Feature | undefined = Feature | undefined,
> {
  /** The operationId, and the method's place in the client: `"orgs.members.list"`. */
  readonly name: N;
  readonly method: M;
  /** Path below `baseUrl`; each `{key}` is filled from the input's `key`. */
  readonly path: string;
  readonly auth: EndpointAuth;
  /** The optional feature that mounts the route. */
  readonly feature: F;
  readonly permission: EndpointPermission | undefined;
  /** Input keys sent as query parameters. */
  readonly query: readonly string[] | undefined;
  /** Input keys sent as the JSON body; `undefined` for a route that takes none. */
  readonly body: readonly string[] | undefined;
  /** The input's `revision` is sent as `If-Match`. */
  readonly revision: boolean;
  /** For a GET answering an object with one array: that array's key. */
  readonly list: string | undefined;
  /** Never set: carries the input and result types. */
  readonly types?: { readonly input: I; readonly result: R };
}

/** Any generated endpoint. */
export type AnyEndpoint = Endpoint<string, HttpMethod, any, any, Feature | undefined>;

/** The input an endpoint takes (`void` for none). */
export type InputOf<E> = E extends Endpoint<string, HttpMethod, infer I, any, any> ? I : never;
/** What an endpoint answers. */
export type ResultOf<E> = E extends Endpoint<string, HttpMethod, any, infer R, any> ? R : never;

/**
 * Public metadata of one go-auth route. Framework packages build cache keys
 * from `name` and choose query or mutation helpers from `kind`; see
 * {@link endpointOf}.
 */
export interface EndpointInfo {
  /** Stable dotted name, the OpenAPI operationId: `"orgs.members.list"`. */
  readonly name: string;
  readonly method: HttpMethod;
  /** Path below `baseUrl` with `{param}` placeholders filled from the input. */
  readonly path: string;
  /** The optional feature that mounts the route. */
  readonly feature: Feature | undefined;
  /** `"query"` for reads (GET), `"mutation"` for writes. */
  readonly kind: "query" | "mutation";
  /** What go-auth's route requires of the caller; `undefined` when it requires no permission. */
  readonly permission: EndpointPermission | undefined;
}

const ENDPOINT = Symbol.for("@go-auth/client.endpoint");
const ENDPOINTS = Symbol.for("@go-auth/client.endpoints");

/**
 * The route behind a client method, or `undefined` for helpers that send no
 * request of their own (`oauth.start`, `pending.cancel`, ...).
 *
 * ```ts
 * const info = endpointOf(goAuth.orgs.members.list); // { name: "orgs.members.list", kind: "query", ... }
 * ```
 */
export function endpointOf(method: unknown): EndpointInfo | undefined {
  const def = declarationOf(method);
  if (!def) return undefined;
  const { name, method: verb, path, feature, permission } = def;
  return { name, method: verb, path, feature, kind: kindOf(def), permission };
}

/** `"query"` for a GET, `"mutation"` for a write. */
export function kindOf(def: Pick<AnyEndpoint, "method">): "query" | "mutation" {
  return def.method === "GET" ? "query" : "mutation";
}

/** Internal: the endpoint behind a method, for the SDK and its tests. */
export function declarationOf(method: unknown): AnyEndpoint | undefined {
  return typeof method === "function" ? (method as unknown as Record<symbol, AnyEndpoint | undefined>)[ENDPOINT] : undefined;
}

/** Internal: every endpoint a method can call (one, or two for a method over two routes), for tests. */
export function declarationsOf(method: unknown): readonly AnyEndpoint[] {
  if (typeof method !== "function") return [];
  const all = (method as unknown as Record<symbol, readonly AnyEndpoint[] | undefined>)[ENDPOINTS];
  const one = declarationOf(method);
  return all ?? (one ? [one] : []);
}

/** Marks `fn` as calling `defs` (the first is the one {@link endpointOf} reports). */
export function tagged<F extends (...args: never[]) => unknown>(fn: F, ...defs: [AnyEndpoint, ...AnyEndpoint[]]): F {
  Object.defineProperty(fn, ENDPOINT, { value: defs[0] });
  if (defs.length > 1) Object.defineProperty(fn, ENDPOINTS, { value: Object.freeze(defs) });
  return fn;
}
