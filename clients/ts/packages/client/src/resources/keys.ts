/**
 * One segment of a {@link ResourceKey}: a name or id, or (last) the
 * parameters of a list.
 */
export type KeyPart = string | number | Readonly<Record<string, unknown>>;

/**
 * Names one piece of go-auth data, from the general to the specific:
 * `["org", orgId, "members", "list", { limit: 100 }]`. A key is also the
 * prefix of every key under it, so `["org", orgId]` covers that org and all
 * its parts.
 */
export type ResourceKey = readonly KeyPart[];

/**
 * A string for a key: the same key gives the same string whatever the order
 * of its objects' properties, and `undefined` properties are left out. For
 * caches that index by string.
 */
export function keyHash(key: ResourceKey): string {
  return JSON.stringify(key, (_name, value: unknown) =>
    value && typeof value === "object" && !Array.isArray(value)
      ? Object.fromEntries(Object.entries(value as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : value,
  );
}

/** Whether `key` is `prefix` or lies under it. Prefixes hold names and ids only. */
export function keyStartsWith(key: ResourceKey, prefix: ResourceKey): boolean {
  if (prefix.length > key.length) return false;
  return prefix.every((part, i) => part === key[i]);
}

/** Request parameters as a key segment: `undefined` values left out. */
export function paramsPart(params: object | null | undefined): Readonly<Record<string, unknown>> {
  return Object.fromEntries(Object.entries(params ?? {}).filter(([, value]) => value !== undefined));
}

/**
 * What a successful write changed, as key prefixes (see `goAuthQueries`):
 *
 * - `refetch`: reload now what is shown under these keys, and mark the rest stale.
 * - `stale`: mark stale; reload only when next shown.
 */
export interface ResourceChanges {
  readonly refetch: readonly ResourceKey[];
  readonly stale: readonly ResourceKey[];
}
