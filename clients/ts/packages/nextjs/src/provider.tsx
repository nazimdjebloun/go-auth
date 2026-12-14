"use client";
// A client component: it uses the router, so a server layout renders it with
// plain props (or a Promise of the session, see `initialState`).
import { createContext, Suspense, use, useContext, useEffect, useRef, useState, useTransition, type MutableRefObject, type ReactNode } from "react";
import { flushSync } from "react-dom";
import { usePathname, useRouter } from "next/navigation";
import {
  GoAuthProvider as ReactGoAuthProvider,
  type GoAuthProviderProps as ReactGoAuthProviderProps,
  type InitialAuthState,
  type SignOutReason,
} from "@go-auth/react";

export interface GoAuthProviderProps extends Omit<ReactGoAuthProviderProps, "initialState"> {
  /**
   * The session the server read for this request
   * (`goAuthServer.initialState()`), so the page renders signed in on the
   * server and the browser does not load the session again. Read once, when
   * the provider mounts.
   *
   * Pass the value, awaited in an async server component, or the Promise
   * itself, not awaited: the provider then waits for it (React's `use`).
   * Either way the provider renders inside a `<Suspense>` boundary, since
   * the session is read per request.
   *
   * ```tsx
   * // app/layout.tsx: no await, so no async component of its own
   * <Suspense>
   *   <Providers initialState={goAuthServer.initialState()}>{children}</Providers>
   * </Suspense>
   * ```
   */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- the state of any user type; the client types it
  initialState?: InitialAuthState<any> | undefined | PromiseLike<InitialAuthState<any> | undefined>;
  /**
   * Where the user goes after signing out themselves (`goAuth.signOut()`),
   * such as `"/login"`. Default: they stay, and the page reloads its server
   * components, so a page that requires a session redirects to sign-in.
   *
   * Set it in an app whose signed-in pages render on the server: the
   * sign-in page is then reached without `?next=` pointing back at the
   * previous user's page. A session that ends on its own (expired, revoked)
   * always reloads in place, so its user comes back to the same page.
   */
  afterSignOut?: string | undefined;
  /**
   * Shown instead of the page between the session ending and the page that
   * follows (the sign-in page, or the reloaded one). Default: nothing.
   */
  signingOut?: ReactNode;
}

/** The last reason the session ended, for `<RequireAuth>`'s redirect. */
const SignOutReasonContext = createContext<MutableRefObject<SignOutReason | null> | null>(null);

/**
 * `<GoAuthProvider>` from `@go-auth/react` (same props), plus what a Next.js
 * app needs when the session ends in the browser: server components are
 * rendered again (`router.refresh()`), so pages that read the session on
 * the server follow a sign-out without a full reload. See `afterSignOut`.
 *
 * Until that navigation finishes it renders `signingOut` instead of its
 * children, so client components on a signed-in page (which call
 * `goAuth.useUser()`) never render signed out. Keep app-wide UI that must
 * stay up, such as a toaster, outside the provider.
 *
 * ```tsx
 * <GoAuthProvider client={goAuth} initialState={initialState} afterSignOut="/login">
 *   {children}
 * </GoAuthProvider>
 * ```
 */
export function GoAuthProvider({ afterSignOut, signingOut = null, initialState, children, ...props }: GoAuthProviderProps) {
  // A Promise from a server component: suspend until the session is in.
  const initial = isPromiseLike(initialState) ? use(initialState) : initialState;
  const router = useRouter();
  // The current path, from <Pathname> below. Read there, inside a boundary of
  // its own: usePathname() is request data on a dynamic route, and reading it
  // here would keep the whole app from prerendering (cacheComponents) unless
  // the app wrapped the provider in a <Suspense> of its own.
  const [pathname, setPathname] = useState<string | null>(null);
  const path = useRef<string | null>(null);
  const reason = useRef<SignOutReason | null>(null);
  // From the moment the session ends until the page that follows has rendered.
  const [leaving, setLeaving] = useState<{ from: string | null } | null>(null);
  const [navigating, startNavigation] = useTransition();
  const wasNavigating = useRef(false);
  const { client } = props;
  useEffect(
    () =>
      client.events.on("signedOut", (event) => {
        reason.current = event.reason;
        // Committed at once, before React renders the signed-out state, so
        // the page's signed-in components never render without a user.
        flushSync(() => setLeaving({ from: path.current }));
        startNavigation(() => {
          if (event.reason === "logout" && afterSignOut) router.replace(afterSignOut);
          else router.refresh();
        });
      }),
    [client, router, afterSignOut],
  );
  // The page that follows is on screen once the navigation started above has
  // run and settled, or the route changed. A signed-in user (another tab)
  // and a time limit end it too, so the page never stays hidden.
  useEffect(() => {
    if (!leaving) return;
    if (navigating) {
      wasNavigating.current = true;
      return;
    }
    if (wasNavigating.current || pathname !== leaving.from) {
      wasNavigating.current = false;
      setLeaving(null);
    }
  }, [leaving, navigating, pathname]);
  useEffect(() => {
    if (!leaving) return;
    const stop = client.events.on("signedIn", () => setLeaving(null));
    const timer = setTimeout(() => setLeaving(null), 10_000);
    return () => {
      stop();
      clearTimeout(timer);
    };
  }, [leaving, client]);
  return (
    <SignOutReasonContext.Provider value={reason}>
      <Suspense fallback={null}>
        <Pathname
          onChange={(next) => {
            path.current = next;
            setPathname(next);
          }}
        />
      </Suspense>
      <ReactGoAuthProvider {...props} initialState={initial}>
        {leaving ? signingOut : children}
      </ReactGoAuthProvider>
    </SignOutReasonContext.Provider>
  );
}

/** Reports the current path to the provider. Renders nothing. */
function Pathname({ onChange }: { onChange: (pathname: string) => void }) {
  const pathname = usePathname();
  const report = useRef(onChange);
  report.current = onChange;
  useEffect(() => report.current(pathname), [pathname]);
  return null;
}

function isPromiseLike<T>(value: T | PromiseLike<T>): value is PromiseLike<T> {
  return typeof (value as { then?: unknown } | null | undefined)?.then === "function";
}

/**
 * Why the session last ended in this tab (`"logout"` when the user signed
 * out themselves), read when a guard redirects. `null` outside this package's
 * provider or before any sign-out.
 */
export function useLastSignOutReason(): () => SignOutReason | null {
  const ref = useContext(SignOutReasonContext);
  return () => ref?.current ?? null;
}
