# @go-auth/ssr

> Internal guide: the full reference for `@go-auth/ssr`, kept with the code
> and updated in the same change. It is not published (the package.json
> `files` list leaves `docs/` out) and is the source for the user
> documentation. The package README covers only the basics.

go-auth from a JS server: route handlers, server actions, middleware and
server-rendered pages. It is the foundation that server-rendering framework
packages (`@go-auth/nextjs`, ...) build on, and works on its own in any
runtime with web-standard `Request` / `Headers` (Node 22.12+, Deno, Bun, edge
runtimes).

```sh
npm install @go-auth/ssr
```

It includes [`@go-auth/client`](../../client/docs/guide.md) and re-exports all of it, so
import everything (`errorMessage`, `isGoAuthError`, the types) from
`@go-auth/ssr`. It also ships the `go-auth` command that writes the
generated config:

```sh
go run ./cmd/describe | npx go-auth generate --out src/go-auth.config.ts
```

Which function depends on whether your code can set cookies on its
response:

| function | for | cookies |
| --- | --- | --- |
| [`getSession`](#getsession-who-is-signed-in) | who is signed in, in a server-rendered page or layout (cannot set cookies) | sends the session cookie only |
| [`createReadOnlyClient`](#createreadonlyclient-reads-in-a-page) | reading more (orgs, permissions, ...) in a page; writes are rejected | sends the session cookie only |
| [`createServerClient`](#createserverclient-the-full-client) | everything, in route handlers, server actions and middleware | forwards the browser's cookies, relays go-auth's `Set-Cookie` |
| [`refreshSession`](#refreshsession-middleware) | middleware's session check, refreshing an expired session | forwards the browser's cookies, relays go-auth's `Set-Cookie` |
| [`initialStateOf`](#hand-the-session-to-the-browser) | passing the session to the browser client | none |

The admin panel's session has the [same four functions](#admin-session).

## `getSession`: who is signed in

```ts
import { getSession } from "@go-auth/ssr";
import { goAuthConfig } from "./go-auth.config";

const result = await getSession(request, {
  baseUrl: process.env.GOAUTH_URL!,
  config: goAuthConfig,
});

switch (result.status) {
  case "signedIn":
    return render(result.user, result.session);
  case "signedOut":
    return redirect("/login");
  case "refreshRequired":
  case "verificationRequired":
    return renderShell(); // let the browser client take over
}
```

`request` is a Fetch `Request`, anything with `headers`, or the headers
alone (`Headers`, or a framework's read-only headers object). The options
are the client's (`baseUrl`, `config`, `features`, `headers`, `fetch`,
`onRequest`, `onResponse`, ...), plus [`cookieNames`](#cookie-names) and
[`clientIp`](#the-visitors-ip).

It resolves `{ status, user, session }`:

| status | meaning | `user` |
| --- | --- | --- |
| `signedIn` | a valid session | the user, typed by your config |
| `signedOut` | no session, or one go-auth ended for good (revoked, banned) | `null` |
| `refreshRequired` | the session cookie is missing or expired, but a refresh cookie is present | `null` |
| `verificationRequired` | signed in, but the email address must be verified first | `null` |

**`refreshRequired` is not signed out.** Do not redirect to sign-in: render
a page the browser client completes (it refreshes the session on its first
request), or refresh earlier, in middleware, with
[`refreshSession`](#refreshsession-middleware).

Visitors with no session cookie cost no request. It throws
`GoAuthNetworkError` when go-auth cannot be reached, and a `GoAuthError`
for any answer that is not about the session (a 5xx, ...).

### Why it is read-only

go-auth refreshes a session on any request that carries a refresh cookie
and a missing or expired session cookie, and the refresh replaces the refresh token. A
server-rendered page cannot send new cookies to the browser, which would
then keep the replaced token; reusing it later can make go-auth revoke the
session. So `getSession` sends go-auth the session cookie only, never the
refresh cookie, and answers `refreshRequired` where a refresh would be
needed.

## `createReadOnlyClient`: reads in a page

A page often needs more than the user: their organizations, their role and
permissions. `createReadOnlyClient` is the normal client for that, with the
same safety as `getSession`: it sends the session cookie only, so go-auth
never refreshes the session through it.

```ts
import { createReadOnlyClient } from "@go-auth/ssr";

const goAuth = createReadOnlyClient(request, { baseUrl: process.env.GOAUTH_URL!, config: goAuthConfig });

const { orgs } = await goAuth.orgs.list();
const access = await goAuth.orgs.getAccess({ orgId });
if (!access.can("projects.manage")) return notFound();
```

- It takes the same options as `getSession`, plus `dedupe`.
- `dedupe: true` sends each distinct read once: an identical later call
  (same method, path, query and headers) gets a copy of the first one's
  answer, so several components asking for the same data cost one request.
  The answers are kept for the client's life: turn it on only for a client
  that lives for one request in which nothing is written, such as one server
  render. Default `false`.
- Writes (`POST`, `PATCH`, `DELETE`, ...) reject before they reach go-auth:
  a write can sign in, sign out or refresh, and those cookies could not
  reach the browser. Write with `createServerClient` instead.
- An expired session rejects with a `session_expired` error. Check
  `getSession` first, or run `refreshSession` in middleware so pages always
  see a fresh session.

Permission checks are the client's: `access.can(key)`, `canAll(keys)` and
`canAny(keys)` on `access.get()` and `orgs.getAccess()`, typed by your
config, and `hasPermission(access, key)` (with `hasAllPermissions` and
`hasAnyPermission`) for plain access data.

## `createServerClient`: the full client

For code that can set cookies on its response. It returns the normal
[`@go-auth/client`](../../client/docs/guide.md) client for one visitor: it sends the
browser's cookies, and every `Set-Cookie` go-auth answers with (a sign-in,
a refreshed session, a sign-out) goes to `setCookie`.

```ts
import { createServerClient } from "@go-auth/ssr";

export async function POST(request: Request) {
  const headers = new Headers();
  const goAuth = createServerClient(request, {
    baseUrl: process.env.GOAUTH_URL!,
    config: goAuthConfig,
    setCookie: headers,
  });

  const { orgs } = await goAuth.orgs.list();
  return Response.json(orgs, { headers });
}
```

- `setCookie` (required): the `Headers` of the response you return (each
  cookie is appended as a `set-cookie` header), or a function that receives
  the cookie strings. It is required because a refreshed session must reach
  the browser, or the visitor is signed out later.
- `origin`: the browser origin go-auth checks on writes. Default: the
  request's `Origin` header, else the origin of the request URL. Set it when
  this server sees an internal URL (behind a proxy).
- Every other client option works as usual, plus
  [`clientIp`](#the-visitors-ip).

Create one per request: it holds that visitor's cookies.

When your framework's cookie API takes objects rather than `Set-Cookie`
strings (`cookies().set(name, value, options)`), parse each line with
`parseSetCookie` instead of writing a parser of your own:

```ts
import { createServerClient, parseSetCookie } from "@go-auth/ssr";

const goAuth = createServerClient(request, {
  baseUrl: process.env.GOAUTH_URL!,
  setCookie: (lines) => {
    for (const line of lines) {
      const cookie = parseSetCookie(line); // { name, value, path, maxAge, httpOnly, ... } or null
      if (cookie) event.cookies.set(cookie.name, cookie.value, cookie);
    }
  },
});
```

The value is returned exactly as go-auth sent it; decode it first if your
framework encodes values when it writes them (Next.js does, and
`@go-auth/nextjs` handles that). `removesCookie(cookie)` says whether a line
deletes its cookie, and `applySetCookies(cookieHeader, lines)` gives the
`Cookie` header a later request in the same server pass should send.

## `refreshSession`: middleware

Middleware runs before the page and can set cookies, so it is where an
expired session gets refreshed. `refreshSession` asks go-auth who is
signed in with the browser's cookies; go-auth refreshes the session when it
needs to, and the new cookies go to `setCookie`.

```ts
import { refreshSession } from "@go-auth/ssr";

const headers = new Headers();
const result = await refreshSession(request, {
  baseUrl: process.env.GOAUTH_URL!,
  config: goAuthConfig,
  setCookie: headers,
});

if (result.status === "signedOut") return redirect("/login", { headers });
// Continue to the page with `result.cookie` as its Cookie header,
// and send `headers` to the browser with the response.
```

- It resolves `signedIn`, `signedOut` or `verificationRequired`, never
  `refreshRequired`, plus `cookie`.
- **`cookie`** is the request's `Cookie` header with go-auth's new cookies
  applied. The page rendered after the middleware must read the session
  with it: the cookies the browser sent may hold the token go-auth just
  replaced. How to hand it on is up to the framework (Next.js: the
  middleware's rewritten request headers).
- One request to go-auth per call when the visitor has a session or
  refresh cookie, none otherwise. Limit the middleware to the routes that
  need the session.
- Options: `createServerClient`'s, plus `cookieNames`.

## Hand the session to the browser

`initialStateOf(result)` turns a `getSession` result into the browser
client's `initialState`, so the browser starts settled instead of loading
the session again:

```ts
const result = await getSession(request, options);
const initialState = initialStateOf(result); // serialize into the page

// in the browser
createGoAuthClient({ baseUrl: "/api", config: goAuthConfig, initialState });
```

With React and a module-level client, pass it to the provider instead:
`<GoAuthProvider client={goAuth} initialState={initialState}>` (see
[`@go-auth/react`](../../react/docs/guide.md#server-rendered-sessions)). Do not call
`goAuth.store.hydrate()` while rendering on the server: the module-level
client is shared by every request.

It is `undefined` for `refreshRequired` and `verificationRequired`: the
browser client then loads the session itself (and refreshes it if it can).
It also takes a `refreshSession` result.

## Hand data to the browser's hooks

`prefetch(client, queries)` loads go-auth data with a read-only client, as
plain data the framework package's data hooks start from, so the page
renders with it on the server and the browser does not load it again:

```ts
import { createReadOnlyClient, goAuthQueries, prefetch } from "@go-auth/ssr";

const goAuth = createReadOnlyClient(request, { ...options, dedupe: true });
const data = await prefetch(goAuth, [goAuthQueries.orgs(), goAuthQueries.orgAccess(orgId)]);
// serialize `data` into the page; React: <GoAuthData data={data}>
```

- `goAuthQueries` are the queries the hooks load; pass the parameters the
  hooks use, or the keys differ and the hooks load their own.
- A paged query loads its page and its count.
- A query that fails (no access, go-auth unreachable) is left out: the
  browser loads it and reports the error. `null` entries are skipped.
- Access responses lose `can()` in serialization; the browser side adds it
  back.

## The visitor's IP

Requests from this server reach go-auth from the server's IP, so go-auth
would rate-limit all visitors together. Pass the visitor's IP as
`clientIp`; it is sent as `X-Forwarded-For`:

```ts
createServerClient(request, { ...options, clientIp: visitorIp });
```

- go-auth only reads `X-Forwarded-For` from a trusted proxy: add this
  server to go-auth's `TrustedProxies`.
- Take the IP from your platform (what your host or proxy reports), never
  from a header the visitor can send.

The visitor's `User-Agent` is forwarded automatically (go-auth records it on
sessions). Your own `headers` option is applied last and overrides both.

## Cookie names

`getSession`, `createReadOnlyClient` and `refreshSession` find the session
by its cookie names. Pass the generated `config` (as the browser client does)
and they come from the backend, renamed or not. Without a config, they
default to `goauth_session` and `goauth_refresh` (admin:
`goauth_admin_session` and `goauth_admin_refresh`); if the backend renamed
them (`BrowserConfig`), say so:

```ts
getSession(request, { ...options, cookieNames: { session: "sid", refresh: "rid" } });
```

`cookieNames` wins over the config. `createServerClient` forwards the whole
cookie header and needs no names. It also sends the browser's CSRF cookie as
its token, so a write is one request rather than two; it finds that cookie by
the config's name, else go-auth's default (`_csrf`, admin
`_goauth_admin_csrf`), and without it asks go-auth for a token first.

## Admin session

go-auth's admin panel has its own session, separate from the app's
(`X-GoAuth-Session: admin`, its own cookies). Each function has an admin
version over the admin client (`createGoAuthAdminClient`), with the same
options (the generated `config` included, for the admin cookie names) and
behavior:

| app session | admin session |
| --- | --- |
| `getSession` | `getAdminSession` |
| `createReadOnlyClient` | `createReadOnlyAdminClient` |
| `createServerClient` | `createServerAdminClient` |
| `refreshSession` | `refreshAdminSession` |

```ts
import { createReadOnlyAdminClient, getAdminSession } from "@go-auth/ssr";

const { status } = await getAdminSession(request, { baseUrl: process.env.GOAUTH_URL! });
if (status === "signedOut") return redirect("/admin/login");

const { users } = await createReadOnlyAdminClient(request, { baseUrl: process.env.GOAUTH_URL! })
  .admin.users.list({ limit: 20 });
```

## Framework packages

- Next.js: [`@go-auth/nextjs`](../../nextjs/docs/guide.md) reads the request's cookies and
  headers itself, stores go-auth's cookies through `cookies()`, and adds the
  redirects (`requireSession`, a `proxy.ts` function).
