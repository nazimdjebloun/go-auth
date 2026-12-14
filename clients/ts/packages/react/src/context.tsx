"use client";
// A client module: it creates a React context, which React Server Components
// cannot. Server code may still import the package for its helpers.
import { createContext, useContext, useEffect, useMemo, useState, useSyncExternalStore, type ReactNode } from "react";
import { authStateOf, type AnyGoAuthClient, type AuthState, type ErrorMessages, type InitialAuthState } from "@go-auth/client";
import type { AnyGoAuthAdminClient } from "@go-auth/client/admin";

/** Any client `@go-auth/react` works with: the app client or the admin-panel client. */
export type AnyClient = AnyGoAuthClient | AnyGoAuthAdminClient;

interface GoAuthContextValue {
  client: AnyClient;
  onError: ((error: unknown) => void) | undefined;
  messages: ErrorMessages | undefined;
  /** The provider's `initialState` as an auth state: what the server rendered. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- the context holds any client's state; hooks narrow it
  serverState: AuthState<any> | undefined;
}

const GoAuthContext = createContext<GoAuthContextValue | null>(null);

export interface GoAuthProviderProps {
  /** The client from `createGoAuthClient` (or `createGoAuthAdminClient`), usually a module-level singleton. */
  client: AnyClient;
  /**
   * Called when a {@link useAction} write fails and the hook has no
   * `onError` of its own: one place for error toasts.
   *
   * ```tsx
   * <GoAuthProvider client={goAuth} onError={(err) => toast.error(errorMessage(err))}>
   * ```
   */
  onError?: ((error: unknown) => void) | undefined;
  /**
   * Your wording for error codes, used by `useAction`'s `errorMessage` (see
   * `errorMessage` in `@go-auth/client`): translations, or friendlier text.
   *
   * ```tsx
   * <GoAuthProvider client={goAuth} messages={{ credentials_invalid: "Wrong email or password." }}>
   * ```
   */
  messages?: ErrorMessages | undefined;
  /**
   * The session the server loaded for this request (`initialStateOf` from
   * `@go-auth/ssr`), so the page renders signed in on the server and starts
   * settled in the browser, without a second `GET /auth/me`.
   *
   * Pass it here rather than calling `client.store.hydrate()`: during server
   * rendering a module-level client is shared by every request, so the
   * provider keeps this state in React (per render) and never puts it in the
   * client. In the browser it seeds the client's store before the first
   * render. Read once, when the provider mounts.
   *
   * ```tsx
   * // app/layout.tsx (a server component)
   * const initialState = initialStateOf(await getSession(await headers(), options));
   * <GoAuthProvider client={goAuth} initialState={initialState}>{children}</GoAuthProvider>
   * ```
   */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- the state of any user type; the client types it
  initialState?: InitialAuthState<any> | undefined;
  children?: ReactNode;
}

/**
 * Makes the client available to the hooks and components, and loads the
 * current session once (`client.store.init()`). Wrap the app (or the
 * Next.js root layout's body) in it once.
 */
export function GoAuthProvider({ client, onError, messages, initialState, children }: GoAuthProviderProps) {
  // Computed during the first render, before any child reads the store.
  const [serverState] = useState(() => seed(client, initialState));
  useEffect(() => {
    // A failed first load is kept in `useAuth().error`; init may be called again to retry.
    void client.store.init();
  }, [client]);
  // A new object only when a prop changes, so consumers do not re-render with every parent render.
  const value = useMemo(() => ({ client, onError, messages, serverState }), [client, onError, messages, serverState]);
  return <GoAuthContext.Provider value={value}>{children}</GoAuthContext.Provider>;
}

/**
 * The state the server rendered from `initialState`. In the browser the
 * client's store is seeded with it too (`hydrate` applies once, and never
 * outside a browser), so the first render matches the server's HTML.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- the context holds any client's state; hooks narrow it
function seed(client: AnyClient, initialState: InitialAuthState<any> | undefined): AuthState<any> | undefined {
  if (initialState === undefined) return undefined;
  if (typeof window !== "undefined" && client.store.hydrate(initialState)) return client.store.getServerSnapshot();
  return authStateOf(initialState);
}

/** The provider's client and settings. */
export function useGoAuthContext(): GoAuthContextValue {
  const value = useContext(GoAuthContext);
  if (value === null) throw new Error("@go-auth/react: hooks and components must be used inside <GoAuthProvider>");
  return value;
}

/** The provider's client, for hooks that are not bound to one. */
export function useProvidedClient(): AnyClient {
  return useGoAuthContext().client;
}

/**
 * A client's auth state, re-rendering when it changes. Server rendering and
 * hydration use the provider's `initialState` for its client: the store of a
 * module-level client is shared between requests on a server, so it never
 * holds one visitor's session there.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- the context holds any client's state; hooks narrow it
export function useAuthState(client: AnyClient): AuthState<any> {
  const { store } = client;
  const provided = useContext(GoAuthContext);
  const serverState = provided?.client === client ? provided.serverState : undefined;
  return useSyncExternalStore(store.subscribe, store.getSnapshot, serverState ? () => serverState : store.getServerSnapshot);
}
