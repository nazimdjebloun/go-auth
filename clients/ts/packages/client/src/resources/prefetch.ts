import { withPermissionChecks, type AccessLike } from "../access.js";
import type { ResourceKey } from "./keys.js";
import type { PagedQuery, Query, ResourceClient } from "./queries.js";

/** One loaded query, as plain data a server can hand to the browser. */
export interface PrefetchedEntry {
  readonly key: ResourceKey;
  readonly data: unknown;
  /**
   * The data is an access response: `can()` and the other checks are not
   * data (they do not survive serialization) and are added back in the
   * browser ({@link prefetchedValue}).
   */
  readonly permissions?: true | undefined;
}

/**
 * Data {@link prefetch} loaded on a server, for the framework package's
 * component that hands it to the data hooks. Plain data only: it passes
 * through JSON and React Server Components props.
 */
export type PrefetchedData = readonly PrefetchedEntry[];

/**
 * Loads `queries` with `client` (on a server: a read-only client for the
 * visitor's request), as plain data for the browser's data hooks, so the
 * page renders with the data on the server and the browser does not load
 * it again:
 *
 * ```ts
 * const goAuth = await goAuthServer.readOnlyClient();
 * const data = await prefetch(goAuth, [goAuthQueries.orgs(), goAuthQueries.orgAccess(orgId)]);
 * // <GoAuthData data={data}>...components calling useOrganizations()...</GoAuthData>
 * ```
 *
 * A paged query loads its page and its count. Pass the same parameters the
 * hooks use, or the keys differ and the hooks load their own. A query that
 * fails (no access, go-auth unreachable) is left out: the browser loads it
 * and reports the error. `null` entries are skipped, as the hooks skip them.
 */
export async function prefetch(
  client: ResourceClient,
  queries: readonly (Query<unknown> | PagedQuery<unknown> | null | undefined)[],
): Promise<PrefetchedData> {
  const flat = queries.flatMap((query): Query<unknown>[] => (!query ? [] : "list" in query ? [query.list, query.count] : [query]));
  const results = await Promise.allSettled(flat.map((query) => query.load(client)));
  const entries: PrefetchedEntry[] = [];
  results.forEach((result, i) => {
    if (result.status !== "fulfilled") return;
    const query = flat[i]!;
    entries.push(
      query.hasMethods
        ? // The checks are non-enumerable already; the copy makes sure no function is handed over.
          { key: query.key, data: { ...(result.value as object) }, permissions: true }
        : { key: query.key, data: result.value },
    );
  });
  return entries;
}

/** An entry's value as the hooks show it: access responses get their `can()` checks back. */
export function prefetchedValue(entry: PrefetchedEntry): unknown {
  return entry.permissions ? withPermissionChecks(entry.data as AccessLike) : entry.data;
}
