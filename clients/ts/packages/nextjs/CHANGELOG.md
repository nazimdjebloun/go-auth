# @go-auth/nextjs

## 0.1.1

### Patch Changes

- Published from GitHub Actions with npm provenance. No code changes.
- Updated dependencies
  - @go-auth/client@0.1.1
  - @go-auth/react@0.1.1
  - @go-auth/ssr@0.1.1

## 0.1.0

### Minor Changes

- d4c3af7: First release of the TypeScript SDK for go-auth v0.5.9's browser HTTP API.
  
  - `@go-auth/client`: every go-auth route as a typed method named after its
    OpenAPI operation (`goAuth.orgs.members.list`), generated from go-auth's
    OpenAPI document. CSRF tokens, cookie sessions, `If-Match` revisions and
    typed errors are handled for you, and an observable auth state
    (`signedIn`, `twoFactorRequired`, `verificationRequired`, ...) drives the
    UI. Includes the admin client (`/admin`), permission checks before a call (`canCall`), the shared data
    layer for framework packages (`/resources`), test helpers (`/testing`) and
    the `go-auth generate` command, which types the client from the Go
    server's `Config.Describe()`.
  - `@go-auth/react`: the client with hooks attached (`useAuth`, `useCan`), a
    provider that loads the session, `<AuthGate>` and `<Can>`, `useAction` for
    writes, and data hooks for organizations, sessions and administration that
    reload after writes.
  - `@go-auth/ssr`: the session from a JS server: `getSession`, read-only and
    cookie-relaying clients for route handlers, server actions and middleware,
    and handing the session and loaded data to the browser.
  - `@go-auth/nextjs`: React and SSR for the Next.js App Router (16+):
    `<GoAuthProvider>` that follows sign-out with `router.refresh()`,
    `<RequireAuth>` and `<GuestOnly>`, and `@go-auth/nextjs/server` for server
    components, server actions, route handlers and `proxy.ts`.

### Patch Changes

- Updated dependencies [d4c3af7]
  - @go-auth/client@0.1.0
  - @go-auth/react@0.1.0
  - @go-auth/ssr@0.1.0
