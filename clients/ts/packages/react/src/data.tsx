"use client";
// A client module: it creates a React context. Server components render
// <GoAuthData> with the plain data `prefetch` returned.
import { createContext, useContext, useMemo, useState, type ReactNode } from "react";
import {
  keyHash,
  prefetchedValue,
  resourceCacheOf,
  type PrefetchedData,
  type ResourceKey,
  type ResourceState,
} from "@go-auth/client/resources";
import { useProvidedClient, type AnyClient } from "./context.js";

/** The data `<GoAuthData>` hands to the hooks below it. */
interface Seeds {
  readonly client: AnyClient;
  /** The cache's generation the data belongs to: a sign-in or sign-out since makes it someone else's. */
  readonly generation: number;
  /** Loaded states by key hash; each object stays the same while the data does. */
  readonly states: ReadonlyMap<string, ResourceState<unknown>>;
}

const SeedContext = createContext<Seeds | null>(null);

export interface GoAuthDataProps {
  /** What `prefetch` loaded on the server for this page. */
  data: PrefetchedData;
  children?: ReactNode;
}

/**
 * Hands data loaded on the server (`prefetch`) to the data hooks below it:
 * `useOrganizations()`, `goAuth.useOrgAccess(orgId)`, `<Can>`, ... render
 * with it on the server and in the browser's first render, and the browser
 * does not load it again. Without a matching entry a hook loads as usual.
 *
 * ```tsx
 * // a server component
 * const goAuth = await goAuthServer.readOnlyClient();
 * const data = await prefetch(goAuth, [goAuthQueries.orgs()]);
 * return <GoAuthData data={data}><TeamList /></GoAuthData>;
 * ```
 *
 * Data a server render brings later (a refresh after a server action)
 * replaces what the browser holds. It applies to the provider's client and
 * the session it was loaded for: after a sign-in or sign-out the hooks load
 * their own. Nested `<GoAuthData>` add to the data above them. Needs the
 * provider's `initialState` for the server render: signed out, hooks load
 * nothing.
 */
export function GoAuthData({ data, children }: GoAuthDataProps) {
  const client = useProvidedClient();
  const outer = useContext(SeedContext);
  const cache = resourceCacheOf(client);
  // The session the data was loaded for is the one current when it arrived,
  // not when this re-renders: a re-render after a sign-out must not make the
  // previous user's data look current.
  const [arrival, setArrival] = useState(() => ({ data, generation: cache.generation }));
  const current = arrival.data === data ? arrival : { data, generation: cache.generation };
  if (current !== arrival) setArrival(current);
  const { generation } = current;
  const value = useMemo((): Seeds => {
    const states = new Map(outer && outer.client === client && outer.generation === generation ? outer.states : []);
    for (const entry of data) states.set(keyHash(entry.key), { data: prefetchedValue(entry), error: null, isLoading: false });
    return { client, generation, states };
  }, [data, outer, client, generation]);
  return <SeedContext.Provider value={value}>{children}</SeedContext.Provider>;
}

/**
 * The server-loaded state for `key`, from the nearest `<GoAuthData>`:
 * `undefined` without one, for another client, or once the session changed.
 */
export function useSeeded(client: AnyClient, key: ResourceKey | null): ResourceState<unknown> | undefined {
  const seeds = useContext(SeedContext);
  if (!seeds || !key || seeds.client !== client) return undefined;
  if (resourceCacheOf(client).generation !== seeds.generation) return undefined;
  return seeds.states.get(keyHash(key));
}
