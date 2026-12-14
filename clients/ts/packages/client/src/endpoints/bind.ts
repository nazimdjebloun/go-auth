/* eslint-disable @typescript-eslint/no-explicit-any -- the endpoint engine types methods of every endpoint at once: `any` marks a slot any endpoint's types fill (a bivariant wildcard), never an unchecked value. */
import { GoAuthFeatureDisabledError, isRevisionMismatch } from "../errors.js";
import { disabledMessage, type Feature } from "../features.js";
import type { User } from "../generated/types.js";
import type { ResourceChanges } from "../resources/keys.js";
import type { AuthEffects } from "../store/index.js";
import type { Transport } from "../transport/index.js";
import type { QueryValue, RequestOptions, RequestSpec } from "../transport/types.js";
import { kindOf, tagged, type AnyEndpoint } from "./endpoint.js";

/** What endpoint methods need: the transport and a narrow view of the auth store. */
export interface EndpointContext<U = User> {
  readonly transport: Transport;
  readonly fx: AuthEffects<U>;
}

/**
 * What a write changed in cached data: nothing (`"none"`), fixed keys, or
 * keys read from the input the route was sent (after `prepare`).
 */
export type Changes = "none" | ResourceChanges | ((input: Readonly<Record<string, unknown>>) => ResourceChanges);

/** Sends one request of an endpoint; `handled` lists codes the caller recovers from (no `requestError`). */
export type Send<I, R> = (input: I, options?: RequestOptions, handled?: ReadonlySet<string>) => Promise<R>;

/**
 * How one route behaves beyond sending its request. `I` is the method's
 * input, `W` the route's input and answer as the OpenAPI document types
 * them, `R` the method's result.
 */
export interface Behavior<I = any, WI = any, WR = any, R = any> {
  /** Turns the method's input into the route's: defaults from the auth state, a role as last read into its id and revision. */
  readonly prepare?: ((input: I, fx: AuthEffects<any>) => WI) | undefined;
  /** Turns the answer into the method's result; it also sees the input. */
  readonly map?: ((res: WR, input: I) => R) | undefined;
  /** Applies a successful result to the auth state. */
  readonly effect?: ((fx: AuthEffects<any>, result: R, input: I) => void | Promise<void>) | undefined;
  /** Replaces the method with one built over `send`: a retry, or recovering from an error. */
  readonly wrap?: ((send: Send<I, R>, ctx: EndpointContext<any>) => (input: I, options?: RequestOptions) => Promise<R>) | undefined;
  /**
   * One method over two routes: an input `pick` accepts goes to the
   * endpoint named `other` instead, which the client then leaves out.
   */
  readonly either?: { readonly other: string; readonly pick: (input: I) => boolean } | undefined;
  /** What a successful write changes in cached data. Every write declares it. */
  readonly changes?: Changes | undefined;
}

/** The method an endpoint becomes: `(input, options?)`, with `input` optional when nothing in it is required, or `(options?)` when it takes none. */
export type Method<I, R> = [I] extends [void]
  ? (options?: RequestOptions) => Promise<R>
  : undefined extends I
    ? (input?: I, options?: RequestOptions) => Promise<R>
    : {} extends I
      ? (input?: I, options?: RequestOptions) => Promise<R>
      : (input: I, options?: RequestOptions) => Promise<R>;

type AnyMethod = (...args: any[]) => Promise<unknown>;

/** A method of a feature the client's config turned off: it rejects without a request. */
export function disabledMethod(def: AnyEndpoint, feature: Feature): AnyMethod {
  const fn = () =>
    Promise.reject(
      new GoAuthFeatureDisabledError({ code: "feature_disabled", status: 0, feature, message: disabledMessage(feature, "client") }),
    );
  return tagged(fn, def);
}

/** Builds the method for an endpoint with its behavior. */
export function bind(ctx: EndpointContext<any>, def: AnyEndpoint, behavior: Behavior | undefined): AnyMethod {
  const params = pathParams(def.path);
  const takesInput = params.length > 0 || !!def.query || !!def.body || def.revision;
  const mutation = kindOf(def) === "mutation";
  const changed = (input: unknown) => ctx.transport.events.emit("changed", { endpoint: def.name, input: { ...(input as object) } });
  const send: Send<unknown, unknown> = async (raw, options, handled) => {
    let input = raw ?? {};
    if (behavior?.prepare) input = behavior.prepare(input, ctx.fx) ?? {};
    let res: unknown;
    try {
      res = await ctx.transport.request(toRequest(def, input as Record<string, unknown>, params, options), handled);
    } catch (err) {
      // A stale revision means someone else changed the data: data hooks
      // reload it just as after a successful write, so a retry starts fresh.
      if (mutation && isRevisionMismatch(err)) changed(input);
      throw err;
    }
    try {
      if (def.list) res = withList(res, def.list);
      const result = behavior?.map ? behavior.map(res, raw) : res;
      if (behavior?.effect) await behavior.effect(ctx.fx, result, raw);
      return result;
    } finally {
      // The write happened even if mapping its answer or applying it failed:
      // cached data must still reload.
      if (mutation) changed(input);
    }
  };
  const call = behavior?.wrap ? behavior.wrap(send, ctx) : (input: unknown, options?: RequestOptions) => send(input, options);
  const fn = takesInput ? (input: unknown, options?: RequestOptions) => call(input, options) : (options?: RequestOptions) => call(undefined, options);
  return tagged(fn, def);
}

/** One method over two endpoints: inputs `pick` accepts go to the second. */
export function bindEither(first: AnyMethod, firstDef: AnyEndpoint, second: AnyMethod, secondDef: AnyEndpoint, pick: (input: unknown) => boolean): AnyMethod {
  const fn = (input: unknown, options?: RequestOptions) => (pick(input) ? second : first)(input, options);
  return tagged(fn, firstDef, secondDef);
}

function toRequest(def: AnyEndpoint, values: Record<string, unknown>, params: readonly string[], options: RequestOptions | undefined): RequestSpec {
  let path = def.path;
  for (const param of params) {
    const value = values[param];
    if (typeof value !== "string" || value === "") {
      throw new TypeError(`@go-auth/client: ${def.name} needs a non-empty \`${param}\``);
    }
    path = path.replace(`{${param}}`, encodeURIComponent(value));
  }
  let query: Record<string, QueryValue> | undefined;
  if (def.query) {
    query = {};
    for (const key of def.query) query[key] = values[key] as QueryValue;
  }
  let body: Record<string, unknown> | undefined;
  if (def.body) {
    body = {};
    for (const key of def.body) if (values[key] !== undefined) body[key] = values[key];
  }
  const spec: RequestSpec = { ...options, method: def.method, path, query, body, feature: def.feature };
  if (def.revision) {
    const revision = values["revision"];
    if (typeof revision !== "number") throw new TypeError(`@go-auth/client: ${def.name} needs the \`revision\` you last read`);
    spec.revision = revision;
  }
  return spec;
}

function pathParams(path: string): string[] {
  return [...path.matchAll(/\{([^}]+)\}/g)].map((m) => m[1]!);
}

/** A list response always exposes an array, also from a server that sent `null`. */
function withList(res: unknown, key: string): unknown {
  if (typeof res !== "object" || res === null) return res;
  const value = (res as Record<string, unknown>)[key];
  return value === null || value === undefined ? { ...res, [key]: [] } : res;
}
