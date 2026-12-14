/**
 * `@go-auth/nextjs`: go-auth for Next.js client components.
 *
 * - Everything from `@go-auth/react`: `createGoAuthClient` (the client with
 *   its hooks), `<GoAuthProvider>`, `<AuthGate>`, `<Can>`, `useAction` and
 *   the data hooks, and all of `@go-auth/client`.
 * - `<GoAuthProvider>`: `@go-auth/react`'s, plus a server component refresh
 *   when the session ends (`afterSignOut` for where a sign-out goes).
 * - `<RequireAuth>` and `<GuestOnly>`: `<AuthGate>` with Next.js redirects,
 *   to the sign-in page and back.
 *
 * Server components, server actions, route handlers and `proxy.ts` use
 * `@go-auth/nextjs/server`.
 */
export * from "@go-auth/react";
export { GuestOnly, RequireAuth, type GuestOnlyProps, type RequireAuthProps } from "./guards.js";
// Replaces @go-auth/react's provider (same props, plus `afterSignOut`).
export { GoAuthProvider, type GoAuthProviderProps } from "./provider.js";
export { RETURN_TO_PARAM, signInHref } from "./paths.js";
