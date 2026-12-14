/* eslint-disable @typescript-eslint/no-explicit-any -- the endpoint engine types methods of every endpoint at once: `any` marks a slot any endpoint's types fill (a bivariant wildcard), never an unchecked value. */
import type { Feature } from "../features.js";
import { endpoints } from "../generated/endpoints.js";
import { behavior } from "./behavior.js";
import { bind, bindEither, disabledMethod, type Behavior, type EndpointContext } from "./bind.js";
import type { AnyEndpoint } from "./endpoint.js";

const BEHAVIOR: Readonly<Record<string, Behavior | undefined>> = behavior;

/** Whether a tree value is an endpoint rather than a group. */
export function isEndpoint(value: unknown): value is AnyEndpoint {
  return typeof value === "object" && value !== null && typeof (value as { name?: unknown }).name === "string" && "method" in value;
}

/** Every endpoint of a tree. */
export function endpointsOf(tree: object): AnyEndpoint[] {
  return Object.values(tree).flatMap((value: unknown) => (isEndpoint(value) ? [value] : endpointsOf(value as object)));
}

/** Every endpoint the SDK calls, by name. */
export const ENDPOINTS: ReadonlyMap<string, AnyEndpoint> = new Map(endpointsOf(endpoints).map((def) => [def.name, def]));

/** The behavior of an endpoint, if it has any. */
export function behaviorOf(name: string): Behavior | undefined {
  return BEHAVIOR[name];
}

/** Endpoints another method sends some inputs to (`either`): the client leaves them out. */
const ALTERNATIVES: ReadonlySet<string> = new Set(
  Object.values(BEHAVIOR).flatMap((b) => (b?.either ? [b.either.other] : [])),
);

/**
 * Binds every endpoint of `tree` into a method of the same shape. The
 * methods of a feature `off` reports turned off reject locally with
 * `GoAuthFeatureDisabledError`; a method over two routes (`either`) is
 * available while either route is.
 */
export function bindTree(ctx: EndpointContext<any>, tree: object, off: (feature: Feature) => boolean): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(tree)) {
    if (!isEndpoint(value)) {
      out[key] = bindTree(ctx, value as object, off);
      continue;
    }
    if (ALTERNATIVES.has(value.name)) continue;
    const either = BEHAVIOR[value.name]?.either;
    if (!either) {
      out[key] = bindOne(ctx, value, off);
      continue;
    }
    const other = ENDPOINTS.get(either.other);
    if (!other) throw new TypeError(`@go-auth/client: ${value.name} names an unknown endpoint ${either.other}`);
    out[key] = bindEither(bindOne(ctx, value, off), value, bindOne(ctx, other, off), other, either.pick);
  }
  return out;
}

function bindOne(ctx: EndpointContext<any>, def: AnyEndpoint, off: (feature: Feature) => boolean) {
  return def.feature && off(def.feature) ? disabledMethod(def, def.feature) : bind(ctx, def, BEHAVIOR[def.name]);
}
