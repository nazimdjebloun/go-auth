/* eslint-disable @typescript-eslint/no-explicit-any -- the endpoint engine types methods of every endpoint at once: `any` marks a slot any endpoint's types fill (a bivariant wildcard), never an unchecked value. */
/**
 * The types the client is derived from: the generated endpoint tree, with
 * {@link Overrides} where a method's types are not its route's, and the
 * client's features deciding which methods exist.
 */
import type { Feature, FeatureFlags, IsEnabled } from "../features.js";
import type { endpoints } from "../generated/endpoints.js";
import type { User } from "../generated/types.js";
import type { behavior } from "./behavior.js";
import type { Behavior, Changes, Method } from "./bind.js";
import type { AnyEndpoint, Endpoint, InputOf, ResultOf } from "./endpoint.js";
import type { Overrides, PermissionKeys } from "./signatures.js";

/** The generated tree. */
export type EndpointTree = typeof endpoints;

/** Every endpoint of a tree, as a union. */
export type LeavesOf<T> = T extends AnyEndpoint ? T : { [K in keyof T]: LeavesOf<T[K]> }[keyof T];

/** Every endpoint, as a union. */
export type AnyGeneratedEndpoint = LeavesOf<EndpointTree>;
/** Every endpoint name: `"orgs.members.list" | ...`. */
export type EndpointName = AnyGeneratedEndpoint["name"];
/** The endpoint called `N`. */
export type EndpointNamed<N extends string> = Extract<AnyGeneratedEndpoint, { name: N }>;

/** The client's types: its user, its permission keys and provider names, and its features. */
export interface ClientTypes {
  readonly user: unknown;
  readonly keys: PermissionKeys;
  readonly features: FeatureFlags;
}

type OverridesOf<C extends ClientTypes> = Overrides<C["user"], C["keys"], C["features"]>;
type Lookup<O, N> = N extends keyof O ? O[N] : {};

/** A method's input: its override's, else the route's. */
export type PublicInput<N extends string, C extends ClientTypes = DefaultTypes> =
  Lookup<OverridesOf<C>, N> extends { input: infer I } ? I : InputOf<EndpointNamed<N>>;
/** A method's result: its override's, else the route's. */
export type PublicResult<N extends string, C extends ClientTypes = DefaultTypes> =
  Lookup<OverridesOf<C>, N> extends { result: infer R } ? R : ResultOf<EndpointNamed<N>>;

/** The types of a client with no config: any user, any keys, every feature on. */
export interface DefaultTypes extends ClientTypes {
  readonly user: User;
  readonly keys: PermissionKeys;
  readonly features: {};
}

/** The method endpoint `E` becomes on a client typed by `C`. */
export type MethodOf<E, C extends ClientTypes> =
  E extends Endpoint<infer N, any, any, any, any>
    ? Lookup<OverridesOf<C>, N> extends { method: infer M }
      ? M
      : Method<PublicInput<N, C>, PublicResult<N, C>>
    : never;

/** The endpoints another method sends some inputs to; the client leaves them out. */
export type Alternatives = {
  [N in keyof typeof behavior]: (typeof behavior)[N] extends { either: { other: infer O } } ? O : never;
}[keyof typeof behavior];

type KeepLeaf<E, C extends ClientTypes> =
  E extends Endpoint<infer N, any, any, any, infer F>
    ? N extends Alternatives
      ? false
      : Lookup<OverridesOf<C>, N> extends { method: infer M }
        ? [M] extends [never]
          ? false
          : true
        : F extends Feature
          ? IsEnabled<C["features"], F>
          : true
    : false;

/**
 * The method or group at `K` of a client's tree, for generic code where the
 * features (and so the keys) are not known yet; `never` when they remove it.
 */
export type At<T, K extends PropertyKey> = K extends keyof T ? T[K] : never;

type Keep<V, C extends ClientTypes> = V extends AnyEndpoint ? KeepLeaf<V, C> : keyof ClientOf<V, C> extends never ? false : true;

/**
 * The methods of an endpoint tree for a client typed by `C`: the methods of
 * a turned-off feature, and groups left without any, are absent.
 */
export type ClientOf<T, C extends ClientTypes> = {
  readonly [K in keyof T as Keep<T[K], C> extends true ? K : never]: T[K] extends AnyEndpoint ? MethodOf<T[K], C> : ClientOf<T[K], C>;
};

type IsWrite<N extends string> = EndpointNamed<N> extends Endpoint<any, "GET", any, any, any> ? false : true;
/**
 * An endpoint's behavior. `either.other` is typed as an endpoint name so the
 * table keeps it as a literal: {@link Alternatives} reads it.
 */
type BehaviorFor<N extends string> = Omit<
  Behavior<PublicInput<N>, InputOf<EndpointNamed<N>>, ResultOf<EndpointNamed<N>>, PublicResult<N>>,
  "either"
> & {
  readonly either?: { readonly other: EndpointName; readonly pick: (input: PublicInput<N>) => boolean } | undefined;
};

/**
 * The behavior table's type: every key an endpoint, every write saying what
 * it changes (see `changesOf`).
 */
export type Behaviors = {
  readonly [N in EndpointName as IsWrite<N> extends true ? N : never]: BehaviorFor<N> & { readonly changes: Changes };
} & {
  readonly [N in EndpointName as IsWrite<N> extends true ? never : N]?: BehaviorFor<N>;
};
