import { useCallback, useEffect, useMemo, useRef, useSyncExternalStore } from "react";
import {
  IDLE,
  keyHash,
  LOADING,
  pagedState,
  resourceActive,
  resourceCacheOf,
  type PagedQuery,
  type Query,
  type ResourceState,
} from "@go-auth/client/resources";
import { useAuthState, useProvidedClient, type AnyClient } from "./context.js";
import { useSeeded } from "./data.js";

/** What a data hook returns: the data, its load state and a manual refetch. */
export interface Resource<T> extends ResourceState<T> {
  /** Loads the data again, for example after a failed load. */
  refetch(): Promise<void>;
}

/** What a paged list hook returns: one page of rows, plus how many rows match in all. */
export interface PagedResource<T> extends Resource<T[]> {
  /**
   * How many rows match the filters across every page, from the list's
   * `/count` route, or `undefined` until it loads. The count is cached by
   * the filters alone: turning pages or re-sorting reuses it.
   */
  readonly total: number | undefined;
}

/**
 * A `goAuthQueries` query as React state, from the client's shared cache
 * (`null` skips loading). Loads only while signed in, and only in an effect,
 * so a server render never loads (or caches) anything. `client` defaults to
 * the provider's.
 *
 * Under `<GoAuthData>` with an entry for the query, it renders that data on
 * the server and until the browser's cache has it, and puts it in the cache
 * before deciding to load, so the browser loads nothing.
 */
export function useResource<T>(query: Query<T> | null, bound?: AnyClient): Resource<T> {
  const provided = useProvidedClient();
  const client = bound ?? provided;
  const cache = resourceCacheOf(client);
  const active = resourceActive(query, useAuthState(client));
  // A query is a new object every render: its key's hash identifies it, so
  // the key stays the same object (and the subscription stays) while the hash does.
  const hash = active ? keyHash(query.key) : null;
  const key = useMemo(() => (active ? query.key : null), [hash]);

  const seeded = useSeeded(client, key) as ResourceState<T> | undefined;

  const subscribe = useCallback((listener: () => void) => (key ? cache.subscribe(key, listener) : () => {}), [cache, key]);
  const getSnapshot = () => {
    if (!key) return IDLE;
    const cached = cache.snapshot<T>(key);
    // Nothing in the cache yet: show what the server loaded.
    return seeded && cached.data === undefined && cached.error === null ? seeded : cached;
  };
  // The server never loads: data the browser will load renders as loading
  // (not as empty), unless the server loaded it; hydration starts from the
  // same state.
  const getServerSnapshot = () => (key ? (seeded ?? LOADING) : IDLE);
  const state = useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);

  // The latest query (it closes over the hook's arguments) without reloading on every render.
  const queryRef = useRef(query);
  useEffect(() => {
    queryRef.current = query;
  });
  // Before ensure (effects run in order): server data in the cache is not loaded again.
  useEffect(() => {
    if (key && seeded) cache.seed(key, seeded.data);
  }, [cache, key, seeded]);
  useEffect(() => {
    if (key && queryRef.current) cache.ensure(queryRef.current);
  }, [cache, key]);

  const refetch = useCallback(() => (key ? cache.refetch(key) : Promise.resolve()), [cache, key]);
  return { ...state, refetch };
}

/**
 * One page of a go-auth list and its total, sent in parallel. The count is
 * keyed by the filters only, so a new page costs one request.
 */
export function usePaged<T>(query: PagedQuery<T> | null, bound?: AnyClient): PagedResource<T> {
  const rows = useResource(query?.list ?? null, bound);
  const total = useResource(query?.count ?? null, bound);
  const refetchRows = rows.refetch;
  const refetchTotal = total.refetch;
  const refetch = useCallback(() => Promise.all([refetchRows(), refetchTotal()]).then(() => {}), [refetchRows, refetchTotal]);
  return { ...pagedState(rows, total), refetch };
}
