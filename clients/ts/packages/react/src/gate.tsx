"use client";
// A client module, so a Server Component can render <AuthGate> with plain props.
import type { ReactNode } from "react";
import { useAuthState, useProvidedClient } from "./context.js";

export interface AuthGateProps {
  /** Shown while the session loads. Default: nothing. */
  loading?: ReactNode;
  /**
   * Shown when there is no signed-in user, including a sign-in still waiting
   * for a code: a redirect to your sign-in page, or the form itself.
   */
  signedOut?: ReactNode;
  /**
   * Shown when the session could not be loaded (offline, a 5xx), which is
   * not the same as signed out. `retry` loads it again. Default: `signedOut`.
   */
  error?: ((error: Error, retry: () => void) => ReactNode) | undefined;
  /** Shown to a signed-in user; `goAuth.useUser()` works anywhere inside. */
  children?: ReactNode;
}

/**
 * Renders `children` only for a signed-in user, with the loading, failed
 * load and signed-out cases every protected page needs. Router-agnostic:
 * pass your router's redirect as `signedOut`.
 *
 * ```tsx
 * <AuthGate
 *   loading={<Spinner />}
 *   error={(err, retry) => <Alert>{errorMessage(err)} <button onClick={retry}>Try again</button></Alert>}
 *   signedOut={<Navigate to="/login" />}
 * >
 *   <Outlet />
 * </AuthGate>
 * ```
 */
export function AuthGate({ loading = null, signedOut = null, error, children }: AuthGateProps) {
  const client = useProvidedClient();
  const auth = useAuthState(client);
  if (auth.isLoading) return <>{loading}</>;
  if (auth.isAuthenticated) return <>{children}</>;
  if (auth.error && error) return <>{error(auth.error, () => void client.store.init())}</>;
  return <>{signedOut}</>;
}
