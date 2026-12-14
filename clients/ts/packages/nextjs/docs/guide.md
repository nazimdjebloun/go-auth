# @go-auth/nextjs

> Internal guide: the full reference for `@go-auth/nextjs`, kept with the code
> and updated in the same change. It is not published (the package.json
> `files` list leaves `docs/` out) and is the source for the user
> documentation. The package README covers only the basics.

go-auth for Next.js (App Router, Next.js 16+): the React bindings with
Next.js redirects for client components, and a server entry for server
components, server actions, route handlers and `proxy.ts`.

```sh
npm install @go-auth/nextjs
```

It includes [`@go-auth/react`](../../react/docs/guide.md) and [`@go-auth/ssr`](../../ssr/docs/guide.md) and
re-exports them:

| import | for | includes |
| --- | --- | --- |
| `@go-auth/nextjs` | client components | all of `@go-auth/react` (its `<GoAuthProvider>` extended), plus `<RequireAuth>`, `<GuestOnly>` |
| `@go-auth/nextjs/server` | server components, server actions, route handlers, `proxy.ts` | all of `@go-auth/ssr`, plus `createGoAuthServer` |

It also ships the `go-auth` command that writes the generated config:

```sh
go run ./cmd/describe | npx go-auth generate --out go-auth.config.ts
```

## Setup

Two modules, both from the generated config: the browser client and the
server helpers.

```ts
// lib/go-auth.ts: client components
import { createGoAuthClient } from "@go-auth/nextjs";
import { goAuthConfig } from "@/go-auth.config";

export const goAuth = createGoAuthClient({ baseUrl: "/api", config: goAuthConfig });
```

```ts
// lib/go-auth-server.ts: server code
import { createGoAuthServer } from "@go-auth/nextjs/server";
import { goAuthConfig } from "@/go-auth.config";

export const goAuthServer = createGoAuthServer({ baseUrl: "/api", config: goAuthConfig });
```

`baseUrl` is where go-auth's API is, as the browser sees it:

- A path (`/api`): go-auth answers on this site, from a
  [Go route handler](#go-auth-inside-the-nextjs-app) or a rewrite. The
  server reaches it on its own origin, `http://localhost:$PORT` (set
  `serverOrigin` otherwise). It never uses the request's `Host` header, which
  the visitor controls.
- A full URL (`https://auth.example.com`): used as is by both.

`createGoAuthServer` takes the client options (`config`, `features`,
`fetch`, `timeout`, ...), plus:

- `signInPath`: the sign-in page. Default: `/login`.
- `serverOrigin`: see above.
- `clientIp(headers)`: the visitor's IP, read from a header your host sets,
  so go-auth's rate limits count each visitor apart (list this server in
  go-auth's `TrustedProxies`).
- `cookieNames`: only without a generated config, when the backend renamed
  them.

One `goAuthServer` serves every request: each method reads the request being
handled through `headers()` and `cookies()`, so nothing about a visitor is
kept in it.

## Client components

`@go-auth/nextjs` is one package with two entry points: this one for
client components and `@go-auth/nextjs/server` for server code. Next.js
keeps them apart so server code never reaches the browser bundle.

Everything in [`@go-auth/react`](../../react/docs/guide.md) works as documented there:
`goAuth.useAuth()`, `useOrganizations()`, `<Can>`, `useAction`, ... The
provider, the guards and `<Can>` are client components, so server layouts
render them directly.

### `<GoAuthProvider>`

`@go-auth/react`'s provider (same props) with one addition for Next.js:
when the session ends in the browser, server components render again
(`router.refresh()`), so a page that reads the session on the server
follows a sign-out without a full reload.

- `afterSignOut`: where the user goes after signing out themselves
  (`goAuth.signOut()`), such as `"/login"`. Set it in an app whose
  signed-in pages render on the server; then those pages need no
  client-side guard. Without it the page reloads in place, and one that
  requires a session redirects to sign-in.
- A session that ends on its own (expired, revoked elsewhere) always
  reloads in place, so the user signs in again and comes back to the same
  page.
- Until the page that follows is on screen, the provider renders
  `signingOut` (default: nothing) instead of its children, so client
  components of a signed-in page, which call `goAuth.useUser()`, never
  render signed out. Keep UI that must stay up through a sign-out, such as
  a toaster for `signOutMessage`, outside the provider.

### `<RequireAuth>`

`<AuthGate>` with a redirect: renders its children for a signed-in user,
and sends anyone else to the sign-in page with `?next=` set to the page they
were on. A user whose session ends there is sent too. One who signed out
themselves gets no `?next=`, so whoever signs in next does not land on
their page. Use it in apps whose signed-in pages render in the browser;
server-rendered pages use `requireSession()` and the provider's
`afterSignOut`.

```tsx
// app/(app)/layout.tsx
"use client";
import { RequireAuth } from "@go-auth/nextjs";

export default function AppLayout({ children }: { children: React.ReactNode }) {
  return <RequireAuth loading={<Spinner />}>{children}</RequireAuth>;
}
```

`signInPath` (default `/login`), `loading` (also shown while redirecting),
and `error(err, retry)` for a session that could not load (offline, a 5xx),
which is not the same as signed out.

### `<GuestOnly>`

For the sign-in and sign-up pages: renders its children to a visitor who is
not signed in (including one asked for a code). Once they are signed in, on
arrival or when the form succeeds, it sends them to `?next=` (a page on this
site only, checked with `safeRedirect`), else to `redirectTo`.

```tsx
// app/login/page.tsx
"use client";
import { GuestOnly } from "@go-auth/nextjs";

export default function LoginPage() {
  return (
    <GuestOnly redirectTo="/dashboard">
      <SignInForm /> {/* calls goAuth.signIn.email(...); nothing else to do on success */}
    </GuestOnly>
  );
}
```

`signInHref(signInPath, returnTo)` builds the same `?next=` link yourself
(for a "Sign in to accept" button, ...).

## Server code

### Server components

```tsx
// app/(app)/dashboard/page.tsx
import { goAuthServer } from "@/lib/go-auth-server";

export default async function Dashboard() {
  const { user } = await goAuthServer.requireSession();
  const goAuth = await goAuthServer.readOnlyClient();
  const { orgs } = await goAuth.orgs.list();
  const access = await goAuth.orgs.getAccess({ orgId: orgs[0]!.id });
  return <Projects canCreate={access.can("projects.manage")} />;
}
```

- `getSession()`: `{ status, user, session }` with status `signedIn`,
  `signedOut`, `refreshRequired` or `verificationRequired` (see
  [`getSession`](../../ssr/docs/guide.md#getsession-who-is-signed-in)). Loaded once per request
  (React `cache`), however many components ask. On a page
  [`proxy`](#proxyts) ran for, it reuses the session the proxy checked and
  asks go-auth nothing.
- `requireSession(returnTo?)`: the signed-in session, or a redirect to the
  sign-in page with `?next=` (the page being rendered when [`proxy`](#proxyts)
  runs for it, else `returnTo`). A `refreshRequired` session is redirected
  too: the sign-in page's browser client refreshes it, and `<GuestOnly>`
  brings the user straight back.
- `readOnlyClient()`: the client for reads (organizations, access, your own
  API with `request(...)`). It sends the session cookie only and rejects
  writes: a server component cannot set the cookies a write may answer with.
  One client per request (React `cache`), and identical reads through it go
  to go-auth once, so the layout and the page may both call
  `orgs.list({ limit: 100 })` without a shared helper. Reads with different
  parameters are separate requests. For server components only: in a server
  action or route handler each call creates a new client; use `client()`
  there.

### The session in the browser

Hand the session the server read to the provider, so client components
render signed in on the server and the browser does not load it again.

The provider holds the browser client, whose options include callbacks, so
it lives in a client component of your own:

```tsx
// components/providers.tsx
"use client";
import { GoAuthProvider, type GoAuthProviderProps } from "@go-auth/nextjs";
import { goAuth } from "@/lib/go-auth";

export function Providers({ initialState, children }: { initialState: GoAuthProviderProps["initialState"]; children: React.ReactNode }) {
  return (
    <GoAuthProvider client={goAuth} initialState={initialState} afterSignOut="/login">
      {children}
    </GoAuthProvider>
  );
}
```

The session is read per request, so with Cache Components (Next.js 16's
default) it cannot be part of the prerendered shell: the provider renders
inside a `<Suspense>` boundary. The root layout hands it the session in
one of two ways.

**Pass the Promise.** Call `initialState()` without awaiting it; the
provider waits for it inside the boundary (React's `use`):

```tsx
// app/layout.tsx
import { Suspense } from "react";
import { Providers } from "@/components/providers";
import { goAuthServer } from "@/lib/go-auth-server";

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <Suspense>
          <Providers initialState={goAuthServer.initialState()}>{children}</Providers>
        </Suspense>
      </body>
    </html>
  );
}
```

**Or await it in a server component.** The await must run below the
`<Suspense>`, so it needs an async component of its own. Use this when the
layout does more with the session than hand it over (reading the user to
pick a layout, for example):

```tsx
// app/layout.tsx
async function SessionProviders({ children }: { children: React.ReactNode }) {
  const initialState = await goAuthServer.initialState();
  return <Providers initialState={initialState}>{children}</Providers>;
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <Suspense>
          <SessionProviders>{children}</SessionProviders>
        </Suspense>
      </body>
    </html>
  );
}
```

Both behave the same: one session read per request (the one `proxy.ts`
checked, when it ran), the page streams in behind the same boundary, the
browser does not load the session again, and a read that fails (go-auth
unreachable) reaches the nearest error boundary. The provider reads
`initialState` once, when it mounts; later server renders (`router.refresh()`,
`revalidatePath`) keep the page on screen while they load.

### Server actions and route handlers

`client()` is the full client: it sends the visitor's cookies, and every
cookie go-auth answers with (a refreshed session, a sign-out) is stored
through `cookies()`.

```ts
// app/actions.ts
"use server";
import { revalidatePath } from "next/cache";
import { errorMessage } from "@go-auth/nextjs/server";
import { goAuthServer } from "@/lib/go-auth-server";

export async function createTeam(_: unknown, form: FormData) {
  try {
    const goAuth = await goAuthServer.client();
    await goAuth.orgs.create({ name: String(form.get("name")) });
  } catch (err) {
    return { error: errorMessage(err) };
  }
  revalidatePath("/teams");
  return { error: null };
}
```

go-auth (and your own Go handlers behind `goAuth.request(...)`) check who
is asking and what their role allows, so the action trusts nothing from the
browser. `client()` is not for server components: called while a page
renders, it rejects before sending anything, with an error that points to
`readOnlyClient()`. Any go-auth request may refresh the session and rotate
its refresh token, and the new cookie could not reach the browser.

### `proxy.ts`

```ts
// proxy.ts
import { goAuthServer } from "@/lib/go-auth-server";

export const proxy = goAuthServer.proxy({
  protect: ["/dashboard", "/settings"],
  guestOnly: ["/login", "/register"],
  afterSignIn: "/dashboard",
});

export const config = {
  matcher: ["/((?!api|_next/static|_next/image|favicon.ico).*)"],
};
```

On each page request it:

1. Checks the session, refreshing an expired one (one request to go-auth
   when the visitor has a session or refresh cookie, none otherwise). The
   new cookies go to the browser, and to the page being rendered, which
   would otherwise read the token go-auth just replaced. The session it
   checked goes to the page too, so the page's `getSession()` makes no
   second request: one session check per page view.
2. Redirects a signed-out visitor away from `protect`ed paths (each path and
   everything under it) to the sign-in page with `?next=`.
3. Redirects a signed-in user away from `guestOnly` paths to `?next=`, else
   `afterSignIn`.

With it in place, server components see `signedIn` or `signedOut`, never
`refreshRequired`. The session reaches the page in a request header signed
with a key that never leaves the server process and expires within
seconds; a header a visitor sends is ignored, and the page asks go-auth
instead. Requests to go-auth's own path (`baseUrl`) pass through
untouched; exclude it from the matcher anyway. If go-auth cannot be reached,
the request continues and the page's own check reports the failure. Pages
must still check the session (`requireSession`): a matcher change can leave
a page, or the server actions posted to it, uncovered.

## go-auth inside the Next.js app

With `experimental.goRoutes` (Next.js 16.5+), the Go backend can live in the
Next.js app itself, as one catch-all Go route handler that serves go-auth
and your API under `/api`:

```go
// app/api/[...path]/route.go
package route

import (
	"net/http"

	"example.com/app/internal/server" // builds goauth.New, auth.Mount(mux), your routes
)

func GET(w http.ResponseWriter, r *http.Request)    { server.ServeHTTP(w, r) }
func POST(w http.ResponseWriter, r *http.Request)   { server.ServeHTTP(w, r) }
func PATCH(w http.ResponseWriter, r *http.Request)  { server.ServeHTTP(w, r) }
func DELETE(w http.ResponseWriter, r *http.Request) { server.ServeHTTP(w, r) }
```

- Next.js hands Go the full path (`/api/auth/me`): mount go-auth behind
  `http.StripPrefix("/api", ...)`.
- One process serves every request in production: build go-auth once (a
  `sync.Once` or mutex-guarded constructor on first request), not per
  request.
- Set go-auth's `BaseURL` to the app's origin; `baseUrl: "/api"` on both
  clients.
- Next.js builds only Go modules inside the project: a `replace` directive
  must point inside it (`turbopack.root`).

## Shared reads and types

- Data several server components show (the sidebar and the page both
  listing teams) needs no `cache()` of your own: `readOnlyClient()` sends
  identical reads once per request.

  ```ts
  export async function listTeams() {
    const goAuth = await goAuthServer.readOnlyClient();
    return (await goAuth.orgs.list({ limit: 100 })).orgs;
  }
  ```

- The generated config exports the app's types: `User`, and `OrgAccess` /
  `AppAccess` (with `OrgPermissionKey` / `AppPermissionKey`) for each
  permission scope the backend has on.

  ```ts
  import type { OrgAccess, User } from "@/go-auth.config";
  ```

## Server data in client components

The data hooks (`useOrganizations()`, `goAuth.useOrgAccess(orgId)`, `<Can>`,
...) load in the browser. To render them with data on the server instead,
load it in a server component with `prefetch` and hand it down with
`<GoAuthData>`:

```tsx
// app/(app)/teams/page.tsx (a server component)
import { goAuthQueries, prefetch } from "@go-auth/nextjs/server";
import { GoAuthData } from "@go-auth/nextjs";

export default async function TeamsPage() {
  const goAuth = await goAuthServer.readOnlyClient();
  const data = await prefetch(goAuth, [goAuthQueries.orgs()]);
  return (
    <GoAuthData data={data}>
      <TeamList /> {/* a client component calling useOrganizations() */}
    </GoAuthData>
  );
}
```

- The hooks below it render with that data on the server and in the
  browser's first render, and the browser does not load it again. Writes
  reload it as usual.
- Pass the parameters the hooks use (`goAuthQueries.orgs()` matches
  `useOrganizations()`); with other parameters the keys differ and the hooks
  load their own.
- A query that fails on the server is left out: the browser loads it and
  reports the error.
- Data a later server render brings (`revalidatePath` after a server action)
  replaces what the browser holds. After a sign-in or sign-out the hooks
  ignore it and load their own.
- It needs the provider's `initialState` (see above): a hook that is signed
  out on the server loads nothing.

## Next.js 16 notes

- **Go routes in development**: the first request to `/api` compiles the
  Go route, which can take a minute. The browser client gives up after its
  `timeout` (15s) and reports "The server is taking too long to answer";
  request `/api` once after `next dev` starts (for example
  `curl localhost:3000/api/auth/csrf-token`) to warm it.

- **Cache Components** (on by default in new apps): anything that reads the
  session (`getSession`, `requireSession`, `initialState`, `readOnlyClient`)
  must render inside a `<Suspense>` boundary.
  `<GoAuthProvider>` without `initialState` needs none: it reads the path
  (`usePathname()`) in a boundary of its own, so a root layout that renders
  it directly still prerenders dynamic routes such as `/orgs/[orgId]`.
- **Instant-navigation checks** (development only): a page behind
  `<RequireAuth>` does not render on the server (the session lives in the
  browser), so Next.js reports it as a dropped segment. Either export
  `instant = false` from a server component page or layout, or set
  `experimental.instantInsights.validationLevel: "manual-warning"` for an app
  whose signed-in pages are client-only. Server-rendered pages that await
  the session in a layout can export `instant = false` there.
