"use client";
// Client components: they use the router, so a server layout renders them
// with plain props.
import { useEffect, useRef, type ReactNode } from "react";
import { useRouter } from "next/navigation";
import { AuthGate, safeRedirect } from "@go-auth/react";
import { RETURN_TO_PARAM, signInHref } from "./paths.js";
import { useLastSignOutReason } from "./provider.js";

export interface RequireAuthProps {
  /** The sign-in page. Default: `/login`. The page being left is added as `?next=`. */
  signInPath?: string | undefined;
  /** Shown while the session loads, and while redirecting. Default: nothing. */
  loading?: ReactNode;
  /**
   * Shown when the session could not be loaded (offline, a 5xx), which is
   * not the same as signed out. `retry` loads it again. Default: redirect
   * to sign-in.
   */
  error?: ((error: Error, retry: () => void) => ReactNode) | undefined;
  /** Shown to a signed-in user. */
  children?: ReactNode;
}

/**
 * Renders `children` only for a signed-in user. Anyone else is sent to the
 * sign-in page with `?next=` set to this page, so {@link GuestOnly} brings
 * them back after signing in. A user whose session ends here is sent there
 * too; one who signed out themselves gets no `?next=`, so whoever signs in
 * next does not land on their page.
 *
 * ```tsx
 * // app/(app)/layout.tsx
 * <RequireAuth loading={<Spinner />}>{children}</RequireAuth>
 * ```
 */
export function RequireAuth({ signInPath = "/login", loading = null, error, children }: RequireAuthProps) {
  const lastSignOut = useLastSignOutReason();
  const target = () => (lastSignOut() === "logout" ? signInPath : signInHref(signInPath, location.pathname + location.search));
  return (
    <AuthGate loading={loading} error={error} signedOut={<Redirect to={target}>{loading}</Redirect>}>
      {children}
    </AuthGate>
  );
}

export interface GuestOnlyProps {
  /** Where a signed-in visitor goes when the URL has no usable `?next=`. Default: `/`. */
  redirectTo?: string | undefined;
  /** Shown while the session loads, and while redirecting. Default: nothing. */
  loading?: ReactNode;
  /** Shown to a visitor who is not signed in: the sign-in or sign-up form. */
  children?: ReactNode;
}

/**
 * Renders `children` (a sign-in or sign-up form) only to a visitor who is
 * not signed in, including one asked for a code. Once they are signed in,
 * on arrival or after the form succeeds, it sends them to `?next=` (a page
 * on this site only, see `safeRedirect`), else to `redirectTo`.
 *
 * ```tsx
 * // app/login/page.tsx
 * <GuestOnly redirectTo="/orgs"><SignInForm /></GuestOnly>
 * ```
 */
export function GuestOnly({ redirectTo = "/", loading = null, children }: GuestOnlyProps) {
  return (
    <AuthGate loading={loading} signedOut={children}>
      <Redirect to={() => safeRedirect(new URLSearchParams(location.search).get(RETURN_TO_PARAM), redirectTo)}>{loading}</Redirect>
    </AuthGate>
  );
}

/** Replaces the current page with `to()` once mounted, showing `children` meanwhile. */
function Redirect({ to, children }: { to: () => string; children?: ReactNode }) {
  const router = useRouter();
  // Read once: the target is decided when the redirect starts.
  const target = useRef(to);
  useEffect(() => {
    router.replace(target.current());
  }, [router]);
  return <>{children}</>;
}
