import { useCallback, useEffect, useRef, useState } from "react";
import { errorMessage } from "@go-auth/client";
import { useGoAuthContext } from "./context.js";

/** How a {@link useAction} run ended. */
export type ActionResult<R> = { readonly ok: true; readonly data: R } | { readonly ok: false; readonly error: unknown };

export interface ActionOptions<A extends unknown[], R> {
  /** Called after a run succeeds, with its result and arguments. */
  onSuccess?: ((data: R, ...args: A) => void) | undefined;
  /** Called after a run fails, instead of the provider's `onError`. */
  onError?: ((error: unknown, ...args: A) => void) | undefined;
}

/** What {@link useAction} returns. */
export interface Action<A extends unknown[], R> {
  /**
   * Runs the write. Never rejects: resolves `{ ok: true, data }` or
   * `{ ok: false, error }`, and a failure also goes to `onError` (the
   * hook's, else the provider's).
   */
  run(...args: A): Promise<ActionResult<R>>;
  /** True while a run is in flight. */
  readonly isPending: boolean;
  /** The last run's error, or `null` (cleared when a run starts). */
  readonly error: unknown;
  /** {@link errorMessage} of `error` (with the provider's `messages`), or `null`. */
  readonly errorMessage: string | null;
  /** The last successful run's result. */
  readonly data: R | undefined;
  /** Clears `error` and `data`. */
  reset(): void;
}

interface ActionState<R> {
  pending: number;
  error: unknown;
  data: R | undefined;
}

/**
 * A write with its pending and error state, for buttons and forms:
 *
 * ```tsx
 * const remove = useAction(goAuth.orgs.members.remove);
 * <Button disabled={remove.isPending} onClick={() => remove.run({ orgId, userId })}>Remove</Button>
 * {remove.errorMessage && <p role="alert">{remove.errorMessage}</p>}
 *
 * // Any async function works, such as a write to your own route:
 * const create = useAction((name: string) => goAuth.request<Project>({ method: "POST", path: "/projects", body: { name } }), {
 *   onSuccess: (project) => navigate(`/projects/${project.id}`),
 * });
 * ```
 *
 * go-auth writes (`goAuth.orgs.members.remove`, ...) emit `changed`, and the
 * go-auth data hooks reload what the write changed by themselves.
 * `goAuth.request` writes to your own routes emit nothing unless given
 * `changes` (the go-auth data the route changes, such as `[["orgs"]]`);
 * reloading your own data after them is up to your app.
 */
export function useAction<F extends (...args: never[]) => Promise<unknown>>(
  fn: F,
  options?: ActionOptions<Parameters<F>, Awaited<ReturnType<F>>>,
): Action<Parameters<F>, Awaited<ReturnType<F>>> {
  type A = Parameters<F>;
  type R = Awaited<ReturnType<F>>;
  const { onError: providerOnError, messages } = useGoAuthContext();
  const [state, setState] = useState<ActionState<R>>({ pending: 0, error: null, data: undefined });
  // The latest function and callbacks, so `run` keeps one identity.
  const latest = useRef({ fn, options, providerOnError });
  useEffect(() => {
    latest.current = { fn, options, providerOnError };
  });

  const run = useCallback(async (...args: A): Promise<ActionResult<R>> => {
    setState((s) => ({ ...s, pending: s.pending + 1, error: null }));
    try {
      const data = (await latest.current.fn(...args)) as R;
      setState((s) => ({ pending: s.pending - 1, error: null, data }));
      latest.current.options?.onSuccess?.(data, ...args);
      return { ok: true, data };
    } catch (error) {
      setState((s) => ({ ...s, pending: s.pending - 1, error }));
      const { options: current, providerOnError: fallback } = latest.current;
      if (current?.onError) current.onError(error, ...args);
      else fallback?.(error);
      return { ok: false, error };
    }
  }, []);
  const reset = useCallback(() => setState((s) => ({ ...s, error: null, data: undefined })), []);

  return {
    run,
    isPending: state.pending > 0,
    error: state.error,
    errorMessage: state.error === null || state.error === undefined ? null : errorMessage(state.error, messages),
    data: state.data,
    reset,
  };
}
