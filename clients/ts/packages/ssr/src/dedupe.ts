// The read-only client's `dedupe` option: identical reads within one client's
// life go to go-auth once. Not exported from the package.
import type { FetchLike } from "@go-auth/client";

/** One request in flight or answered, shared by every caller that asked for it. */
interface Shared {
  /** Aborts the request once every caller waiting for it has given up. */
  readonly controller: AbortController;
  readonly response: Promise<Response>;
  /** Callers still waiting for the response headers. */
  waiting: number;
  settled: boolean;
}

/**
 * `fetchFn`, with each distinct GET or HEAD sent once: later identical calls
 * get a copy of the first one's response (`Response.clone()`, so each caller
 * reads its own body). Other methods pass through.
 *
 * Calls are identical when method, URL, headers and the other `fetch` init
 * fields match. The response is kept for as long as this function is, so it
 * belongs to one client used for one request: a write made elsewhere in
 * between is not seen by a repeated read.
 *
 * Each caller's own `signal` still ends its own wait (a timeout, an abort);
 * the shared request is aborted only once no caller is waiting for it. A
 * request that fails is forgotten, so the next identical call sends it again.
 */
export function dedupeReads(fetchFn: FetchLike): FetchLike {
  const shared = new Map<string, Shared>();
  return (input, init) => {
    const method = (init.method ?? "GET").toUpperCase();
    const key = method === "GET" || method === "HEAD" ? keyOf(method, input, init) : undefined;
    if (key === undefined) return fetchFn(input, init);
    if (init.signal?.aborted) return Promise.reject(init.signal.reason);

    let entry = shared.get(key);
    if (!entry) {
      const controller = new AbortController();
      const { signal: _signal, ...rest } = init;
      const created: Shared = { controller, response: fetchFn(input, { ...rest, signal: controller.signal }), waiting: 0, settled: false };
      created.response.then(
        () => void (created.settled = true),
        () => {
          created.settled = true;
          if (shared.get(key) === created) shared.delete(key);
        },
      );
      shared.set(key, created);
      entry = created;
    }
    return join(entry, init.signal ?? undefined, () => {
      if (shared.get(key) === entry) shared.delete(key);
    });
  };
}

/** Waits for `entry` as one caller: a copy of the response, or the caller's own abort. */
function join(entry: Shared, signal: AbortSignal | undefined, forget: () => void): Promise<Response> {
  entry.waiting++;
  return new Promise<Response>((resolve, reject) => {
    let done = false;
    const finish = () => {
      done = true;
      entry.waiting--;
      signal?.removeEventListener("abort", onAbort);
    };
    const onAbort = () => {
      if (done) return;
      finish();
      reject(signal!.reason);
      // Nobody is left to read the answer: stop the request, and let the
      // next identical call send a new one.
      if (entry.waiting === 0 && !entry.settled) {
        forget();
        entry.controller.abort(signal!.reason);
      }
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    entry.response.then(
      (response) => {
        if (done) return;
        finish();
        try {
          resolve(response.clone());
        } catch (err) {
          reject(err);
        }
      },
      (err: unknown) => {
        if (done) return;
        finish();
        reject(err);
      },
    );
  });
}

/** What makes two calls the same request; `undefined` when the init cannot be compared. */
function keyOf(method: string, input: string, init: RequestInit): string | undefined {
  const { signal: _signal, headers, body: _body, method: _method, ...rest } = init;
  const headerList: string[] = [];
  new Headers(headers).forEach((value, name) => headerList.push(`${name}:${value}`));
  let fields: string;
  try {
    fields = JSON.stringify(sorted(rest));
  } catch {
    return undefined;
  }
  return JSON.stringify([method, input, headerList, fields]);
}

/** `value` with object keys in a fixed order at every depth, so equal init fields give equal keys. */
function sorted(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sorted);
  if (typeof value !== "object" || value === null) return value;
  return Object.fromEntries(
    Object.keys(value)
      .sort()
      .map((name) => [name, sorted((value as Record<string, unknown>)[name])]),
  );
}
