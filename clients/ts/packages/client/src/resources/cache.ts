import { changesOf } from "./invalidation.js";
import { keyHash, keyStartsWith, type ResourceKey } from "./keys.js";
import type { Query, ResourceClient } from "./queries.js";

/** A cached value and its load state. */
export interface ResourceState<T> {
  /** The last loaded value, kept while a reload runs. */
  readonly data: T | undefined;
  /** The last load's error, or `null`. */
  readonly error: unknown;
  /** True until the first value arrives. */
  readonly isLoading: boolean;
}

/** Nothing to load (no key, or nobody signed in). */
export const IDLE: ResourceState<never> = Object.freeze({ data: undefined, error: null, isLoading: false });
/** Not loaded yet. */
export const LOADING: ResourceState<never> = Object.freeze({ data: undefined, error: null, isLoading: true });

/** A value shown again after this long unshown is reloaded in the background. */
export const REVALIDATE_AFTER_MS = 5_000;
/** An entry nobody has shown for this long is forgotten. */
export const FORGET_AFTER_MS = 5 * 60_000;

interface Entry {
  key: ResourceKey;
  state: ResourceState<unknown>;
  load: ((signal: AbortSignal) => Promise<unknown>) | null;
  listeners: Set<() => void>;
  inflight: Promise<void> | null;
  /** Aborts the load in flight. */
  abort: AbortController | null;
  /** Reload when next needed: a write changed the data. */
  stale: boolean;
  /** When the last load settled (`0`: never). */
  settledAt: number;
  /** Since when nobody shows it (`null` while someone does). */
  idleSince: number | null;
}

/**
 * The go-auth data a client's framework bindings share: one entry per
 * {@link Query} key, loaded once for everything that shows it, reloaded
 * after a write that changes it (`changesOf`), and emptied when the user
 * signs in or out. A value shown again after {@link REVALIDATE_AFTER_MS}
 * shows at once and reloads behind; one nobody has shown for
 * {@link FORGET_AFTER_MS} is dropped, so paging and searching do not pile
 * up entries. It uses no timers.
 *
 * A framework package connects it to its reactivity:
 *
 * - read with `snapshot(key)` (the same object until the entry changes),
 * - `subscribe(key, listener)` while a component shows the value,
 * - `ensure(query)` when a component mounts, and only then.
 *
 * Load only while someone is signed in (`resourceActive`), and never while
 * rendering on a server: there a module-level client, and so its cache, is
 * shared by every request.
 */
export class ResourceCache {
  private readonly entries = new Map<string, Entry>();
  private gen = 0;

  constructor(private readonly client: ResourceClient) {
    client.events.on("changed", (event) => {
      const { refetch, stale } = changesOf(event);
      this.mark(stale, false);
      this.mark(refetch, true);
    });
    client.events.on("signedIn", () => this.clear());
    client.events.on("signedOut", () => this.clear());
  }

  /**
   * Changes every time the user signs in or out (and the cache empties).
   * Data loaded for one session is valid only while it stays the same.
   */
  get generation(): number {
    return this.gen;
  }

  /** The entry's state: `LOADING` for a key nothing loaded yet. */
  snapshot<T>(key: ResourceKey): ResourceState<T> {
    return (this.entries.get(keyHash(key))?.state ?? LOADING) as ResourceState<T>;
  }

  /** Calls `listener` after every change to the entry. Returns the unsubscribe function. */
  subscribe(key: ResourceKey, listener: () => void): () => void {
    const entry = this.entry(key);
    if (entry.listeners.size === 0) {
      entry.idleSince = null;
      // Shown again: keep the old value on screen and reload it behind.
      if (entry.settledAt > 0 && !entry.inflight && Date.now() - entry.settledAt > REVALIDATE_AFTER_MS) {
        entry.stale = true;
        if (entry.load) void this.run(entry);
      }
    }
    entry.listeners.add(listener);
    return () => {
      entry.listeners.delete(listener);
      if (entry.listeners.size === 0) entry.idleSince = Date.now();
    };
  }

  /** Loads the query unless its entry holds fresh data, is loading, or failed (a failure waits for `refetch`). */
  ensure(query: Query<unknown>): void {
    const entry = this.entry(query.key);
    entry.load = (signal) => query.load(this.client, signal);
    if (entry.inflight) return;
    if (entry.stale || (entry.state.data === undefined && entry.state.error === null)) void this.run(entry);
  }

  /**
   * Puts data loaded elsewhere (on the server, for the page being shown)
   * into the entry, as if a load had just settled, and tells its listeners.
   * Skipped while a load is in flight: that load brings the data too. A
   * later `ensure` does not load it again; a write that changes it does.
   */
  seed(key: ResourceKey, data: unknown): void {
    const entry = this.entry(key);
    if (entry.inflight) return;
    entry.state = { data, error: null, isLoading: false };
    entry.stale = false;
    entry.settledAt = Date.now();
    entry.listeners.forEach((listener) => listener());
  }

  /** Loads the entry again (with the last `ensure`d query); joins a load in flight. */
  refetch(key: ResourceKey): Promise<void> {
    const entry = this.entry(key);
    return entry.inflight ?? this.run(entry);
  }

  private entry(key: ResourceKey): Entry {
    const hash = keyHash(key);
    let entry = this.entries.get(hash);
    if (!entry) {
      this.forgetIdle();
      entry = { key, state: LOADING, load: null, listeners: new Set(), inflight: null, abort: null, stale: false, settledAt: 0, idleSince: Date.now() };
      this.entries.set(hash, entry);
    }
    return entry;
  }

  /** Drops entries nobody has shown for a while. Runs when a new key arrives, so it needs no timer. */
  private forgetIdle() {
    const now = Date.now();
    for (const [hash, entry] of this.entries) {
      if (entry.listeners.size === 0 && !entry.inflight && entry.idleSince !== null && now - entry.idleSince > FORGET_AFTER_MS) {
        this.entries.delete(hash);
      }
    }
  }

  private run(entry: Entry): Promise<void> {
    const load = entry.load;
    if (!load) return Promise.resolve();
    const generation = this.gen;
    entry.stale = false;
    const controller = new AbortController();
    entry.abort = controller;
    // A loader that throws synchronously becomes the entry's error, like a rejection.
    const promise: Promise<void> = new Promise<unknown>((resolve) => resolve(load(controller.signal))).then(
      (data) => this.settle(entry, promise, generation, { data, error: null, isLoading: false }),
      (error: unknown) => this.settle(entry, promise, generation, { data: entry.state.data, error, isLoading: false }),
    );
    entry.inflight = promise;
    return promise;
  }

  private settle(entry: Entry, promise: Promise<void>, generation: number, state: ResourceState<unknown>) {
    // A load from before a sign-in or sign-out must not forget the newer load
    // that replaced it, or the next ensure/refetch starts a duplicate.
    if (entry.inflight === promise) {
      entry.inflight = null;
      entry.abort = null;
    }
    // A sign-in or sign-out since the request started: the answer belongs to someone else.
    if (generation !== this.gen || this.entries.get(keyHash(entry.key)) !== entry) return;
    entry.settledAt = Date.now();
    entry.state = state;
    // A write landed while this load was in flight: load again for its result.
    if (entry.stale && entry.listeners.size > 0) void this.run(entry);
    entry.listeners.forEach((listener) => listener());
  }

  private mark(prefixes: readonly ResourceKey[], refetchShown: boolean) {
    if (prefixes.length === 0) return;
    for (const entry of this.entries.values()) {
      if (!prefixes.some((prefix) => keyStartsWith(entry.key, prefix))) continue;
      entry.stale = true;
      if (refetchShown && entry.listeners.size > 0 && !entry.inflight) void this.run(entry);
    }
  }

  /**
   * Forgets every value. Shown entries stay (they are subscribed to) and
   * reload when next needed. Loads in flight are aborted: they were sent with
   * the previous session, and their answers would be dropped anyway.
   */
  private clear() {
    this.gen++;
    for (const [hash, entry] of this.entries) {
      entry.abort?.abort(sessionChangedReason());
      entry.abort = null;
      if (entry.listeners.size === 0) {
        this.entries.delete(hash);
        continue;
      }
      entry.state = LOADING;
      entry.inflight = null;
      entry.stale = false;
      entry.settledAt = 0;
      entry.listeners.forEach((listener) => listener());
    }
  }
}

function sessionChangedReason(): Error {
  const message = "The session changed while this request was in flight";
  return typeof DOMException === "function" ? new DOMException(message, "AbortError") : Object.assign(new Error(message), { name: "AbortError" });
}

const caches = new WeakMap<object, ResourceCache>();

/** The client's cache, created on first use: every binding of one client shares it. */
export function resourceCacheOf(client: ResourceClient): ResourceCache {
  let cache = caches.get(client);
  if (!cache) {
    cache = new ResourceCache(client);
    caches.set(client, cache);
  }
  return cache;
}

/** Whether a binding should load `query` at all: it has one, and someone is signed in. */
export function resourceActive(query: Query<unknown> | null | undefined, auth: { isAuthenticated: boolean }): query is Query<unknown> {
  return query !== null && query !== undefined && auth.isAuthenticated;
}

/** A paged list's page and total as one state: loading until both arrive, the first error of the two. */
export function pagedState<T>(
  rows: ResourceState<T[]>,
  total: ResourceState<number>,
): ResourceState<T[]> & { readonly total: number | undefined } {
  return {
    data: rows.data,
    total: total.data,
    error: rows.error ?? total.error,
    isLoading: rows.isLoading || total.isLoading,
  };
}
