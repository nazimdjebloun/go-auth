import { behaviorOf } from "../endpoints/tree.js";
import type { ChangedEvent } from "../transport/types.js";
import type { ResourceChanges } from "./keys.js";

export type { ResourceChanges } from "./keys.js";

const NOTHING: ResourceChanges = { refetch: [], stale: [] };

/**
 * The cached data a write changed, from its `changed` event. Every framework
 * package applies it to its cache the same way.
 */
export function changesOf(event: ChangedEvent): ResourceChanges {
  const own = ownChangesOf(event);
  // Admin lists (users, sessions, the audit log, orgs) can change after any write.
  return event.endpoint.startsWith("admin.") ? own : { refetch: own.refetch, stale: [...own.stale, ["admin"]] };
}

/**
 * {@link changesOf} without the admin lists every write marks stale: what
 * the endpoint's behavior says it changes (see `endpoints/behavior.ts`), or
 * the keys `goAuth.request({ changes })` was given.
 */
export function ownChangesOf({ endpoint, input, changes }: ChangedEvent): ResourceChanges {
  if (changes) return { refetch: changes, stale: [] };
  const declared = behaviorOf(endpoint)?.changes;
  if (declared === undefined || declared === "none") return NOTHING;
  return typeof declared === "function" ? declared(input) : declared;
}
