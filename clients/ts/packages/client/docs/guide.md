# @go-auth/client

> Internal guide: the full reference for `@go-auth/client`, kept with the code
> and updated in the same change. It is not published (the package.json
> `files` list leaves `docs/` out) and is the source for the user
> documentation. The package README covers only the basics.

A framework-agnostic TypeScript client for [go-auth](https://github.com/nazimdjebloun/go-auth)'s
browser HTTP API. It has no runtime dependencies and runs anywhere `fetch`
exists: browsers, Node 22.12+, Bun, Deno and edge runtimes. It ships as
ES modules only; Node 22.12 and later can also `require()` it.

It handles CSRF tokens, cookie sessions, `If-Match` revisions and error
decoding, and it keeps an observable auth state that framework bindings can
subscribe to.

```sh
npm install @go-auth/client   # or pnpm add / yarn add / bun add
```

Using a framework? Install its package instead: it includes this client and
re-exports all of it, so you import everything from one place.

| app | install |
| --- | --- |
| React (Vite, ...) | [`@go-auth/react`](../../react/docs/guide.md) |
| A JS server (route handlers, server rendering) | [`@go-auth/ssr`](../../ssr/docs/guide.md) |
| Anything else (a script, another framework) | `@go-auth/client` |

Every `@go-auth/*` package is released under the same version.

## Quick start

```ts
import { createGoAuthClient, signOutMessage } from "@go-auth/client";
import { goAuthConfig } from "./go-auth.config"; // generated, see below

export const goAuth = createGoAuthClient({
  baseUrl: "/api",
  config: goAuthConfig,
  on: {
    signedOut: ({ reason }) => {
      const message = signOutMessage(reason); // null when the user signed out themselves
      if (message) showToast(message);
    },
  },
});

const result = await goAuth.signIn.email({ email, password });
if (result.step === "two_factor") {
  await goAuth.pending.verify(code); // the emailed code
}

await goAuth.signOut();
```

`baseUrl` is where go-auth is mounted: a path on the current origin (behind a
frontend proxy) or an absolute origin such as `https://api.example.com`.
Server-side code needs an absolute URL.

In React, create the client with [`@go-auth/react`](../../react/docs/guide.md)'s
`createGoAuthClient` instead: it is this client with typed hooks attached
(`goAuth.useAuth()`, `goAuth.useCan(...)`).

## The backend config

Your Go program already describes its go-auth setup: `Config.Describe()`.
Generate the client's config from it instead of repeating it by hand:

```go
// cmd/describe/main.go: build the same *goauth.Config your server uses.
description, err := cfg.Describe()
if err != nil {
	log.Fatal(err)
}
json.NewEncoder(os.Stdout).Encode(description)
```

```sh
go run ./cmd/describe | npx go-auth generate --out src/go-auth.config.ts
```

The generated module holds only what a browser may know: which features the
backend serves, the sign-in policy, the password policy, OAuth provider names,
the permissions the backend declares, and the session and CSRF cookie names
(names only: the cookies stay HttpOnly; `@go-auth/ssr` reads them, and a
server-side client reads the CSRF one). Origins, rate limits, proxy and
database settings are dropped. Pass it as `config`:

- **Features.** Methods for a feature the backend has off disappear from the
  client's types, and calling one at runtime rejects with
  `GoAuthFeatureDisabledError` without a request.
- **Permission keys.** Every `can()` check accepts the declared keys plus
  go-auth's built-in ones (`goauth.org.invites.create`, ...). A typo or a key
  removed from the Go config is a type error.
- **Providers.** `oauth.start({ provider })` accepts only the registered
  provider names.
- **Passwords.** `goAuth.validatePassword(password)` returns the message
  go-auth would reject the password with, or `null`, so a form can say so
  before sending. go-auth checks again on every request.
- **Sign-in policy.** `goAuth.config` is the module itself:
  `goAuth.config.authentication.oauthProviders` for sign-in buttons,
  `publicRegistration` for a sign-up link.
- **Types.** The module also exports the app's types: `User` (the signed-in
  user), and for each permission scope the backend has on,
  `AppPermissionKey` / `AppAccess` and `OrgPermissionKey` / `OrgAccess` (what
  `access.get()` and `orgs.getAccess()` return). A scope the backend turns
  off exports none, so code that uses them stops compiling.

`go-auth generate --out <file> --check` writes nothing and exits 1 when the
file no longer matches the backend: run it in CI. Use `--from <file>` to read
the description from a file instead of stdin. Every `@go-auth/*` package
ships the `go-auth` command, and the file it writes imports its type from the
package that ran it (`--import <package>` picks another).

Without a generated config, `features` declares the same flags by hand:

```ts
const goAuth = createGoAuthClient({ baseUrl: "/api", features: { oauth: false, organizations: false } });
goAuth.oauth; // type error
```

`registration`, `invites`, `oauth`, `organizations`, `emailChange`,
`appPermissions`, `appPermissionManagement`, `orgPermissions` and
`orgPermissionManagement` default to enabled, and permission keys are plain
strings.

## Signing in and out

| call | what it does |
| --- | --- |
| `signIn.email({ email, password })` | signs in; resolves with `step`: `"authenticated"`, `"two_factor"` or `"verify_email"` |
| `signUp.email({ name, email, password })` | creates an account (needs the `registration` feature) |
| `pending.verify(code)` | sends the code of whichever step is waiting: two-factor, email verification or an OAuth invitation |
| `pending.resend()` | emails a new code for that step (check `verification.canResend` first) |
| `pending.cancel()` | leaves the step (a "back" button) |
| `signOut()` | ends the session |
| `getSession()` | fetches the current user and session (`GET /auth/me`) |

`pending` reads the step from the [auth state](#auth-state), so one code form
serves sign-in, sign-up and invitations. `pending.verify` resolves with the
new state. When verifying an address starts no session, that state is
`signedOut` with `notice: { type: "emailVerified", email }`, so the sign-in
page can say so and prefill the address. The step-specific methods
(`twoFactor.verify`, `email.verify`, `oauth.verifyInvite`, ...) are still
there.

`on` registers event listeners at creation (the same as `events.on`):
`signedIn({ user })` runs when a session starts or an existing one is loaded,
including a sign-in as another account without signing out first, and
`signedOut({ reason })` when it ends: `"logout"`, `"expired"`, `"revoked"`,
`"banned"`, `"account_deleted"`, `"email_changed"` or `"remote"` (another
tab). `signOutMessage(reason)` words the reasons the user did not choose
(and takes overrides, `null` to silence one).

### OAuth

```ts
// Sign-in page: come back to where the user was going.
await goAuth.oauth.start({ provider: "github", returnTo: searchParams.get("next") });

// Callback page:
const outcome = await goAuth.oauth.handleCallback();
if (outcome.step === "two_factor" || outcome.step === "verify_email") router.replace("/verify");
else router.replace(outcome.returnTo ?? "/");
```

`returnTo` stays in this tab's `sessionStorage`, and `handleCallback` hands
it back only if it is a path on this site. For your own `?next=` handling,
`safeRedirect(target, fallback)` does the same check.

## Auth state

`goAuth.store` holds the current state. `store.init()` loads the session once
(`@go-auth/react`'s provider calls it for you); after that, every call above
keeps it up to date. `init()` never rejects: when go-auth cannot be reached
it resolves with `status: "signedOut"` and `error` set (so a UI can tell
"offline" from "signed out"), and calling it again retries. `store.reload()`
loads again now and rejects on failure; `store.revalidate()` reloads only
when it is worth it (at most every 5 seconds, with a session to check), for
a framework binding to call on navigation. Browser tabs stay in sync through `BroadcastChannel`;
pass `crossTab: false` to turn that off. When the tab is focused or shown
again, or the network comes back, the store reloads the session (at most
every 5 seconds), so a session revoked or an account banned elsewhere is
noticed; pass `revalidateOnFocus: false` to turn that off.

| `status` | meaning | set fields |
| --- | --- | --- |
| `loading` | the session is not loaded yet | |
| `signedOut` | no session | `notice` (or `null`) |
| `twoFactorRequired` | sign-in is waiting for an emailed code | `twoFactor` |
| `verificationRequired` | the email address needs verifying | `verification` |
| `signedIn` | signed in | `user`, `session` |

Every state also has `isLoading`, `isAuthenticated` and `error` (the last
network failure while loading the session, or `null`). Checking
`isAuthenticated` or `status` narrows `user` and `session` to non-null.

`store` is a small external store for other frameworks: `getSnapshot()`, and
`subscribe(listener)`, which calls `listener(state)` on every change.
`goAuth.events.on(...)` (`signedIn`, `signedOut`, `userChanged`,
`sessionChanged`, `requestError`, `changed`) is there for lower-level needs.
`changed` fires after every successful write with the method's name and
input, such as `{ endpoint: "orgs.members.remove", input: { orgId, userId } }`,
and after a write that failed with `revision_mismatch` (the data is stale
either way); framework packages use it to refresh the data the write changed.

### Server-rendered sessions

When the server already loaded the session (with
[`@go-auth/ssr`](../../ssr/docs/guide.md)'s `getSession`, for example in a server-rendered
layout), pass it in and the store starts settled without a request:

```ts
const goAuth = createGoAuthClient({ baseUrl: "/api", initialState: { user, session } });
// or, for a client created once at module level, in the browser:
goAuth.store.hydrate({ user, session });
```

`store.hydrate()` works only in a browser. During server rendering, a
module-level client is shared by every request the server handles, so a
session put in its store would be shown to the next visitor; outside a
browser `hydrate()` changes nothing, returns `false` and logs a warning once.
On a server, either create a client per request with `initialState`, or keep
the session out of the client and render from it directly (`authStateOf`
turns an initial state into an auth state). In React, pass it to
`GoAuthProvider`'s `initialState`, which does that for you.

## Errors

Every API failure rejects with a `GoAuthError` carrying the server's `code`,
`status`, `method` and `path`. Network failures reject with
`GoAuthNetworkError`; one that got no answer within the client's `timeout`
(15s by default) has `timedOut: true`, since the server may only be slow
to start. An aborted request rejects with the signal's reason.

`errorMessage(err)` turns any of them into a sentence for a toast or an
inline error. Server errors keep the server's message; the SDK words the
cases a server message does not cover (no response, rate limits with their
wait, a disabled feature, a lost session, a stale revision). `network`
and `timeout` override the no-response wording; override any code too:

```ts
try {
  await goAuth.signIn.email({ email, password });
} catch (err) {
  showError(errorMessage(err, { credentials_invalid: "Wrong email or password." }));
}
```

To branch on an error instead:

```ts
try {
  await goAuth.account.changeName({ name });
} catch (err) {
  if (isRateLimited(err)) showRetryIn(err.retryAfter);
  else if (isReauthenticationRequired(err)) promptPassword();
  else throw err;
}
```

The helpers are `isGoAuthError`, `isNetworkError`, `isSessionLost`,
`isRateLimited`, `isRevisionMismatch`, `isReauthenticationRequired`,
`isFeatureDisabled` and `isNotInitialized`. The SDK never retries requests.

## Revisioned writes

Writes that go-auth guards with `If-Match` take the objects you read, and
the client sends their ids and revisions:

```ts
const { roles } = await goAuth.orgs.roles.list({ orgId });
const role = roles[0]!;
await goAuth.orgs.roles.update({ role, name: "Editors" });
await goAuth.orgs.roles.setPermissions({ role, permissionKeys: ["projects.manage"] });

// A member's role: the member row carries its assignment revision.
const { members } = await goAuth.orgs.members.list({ orgId });
await goAuth.orgs.members.setRole({ member: members[0]!, role });
await goAuth.orgs.members.setRole({ member: members[0]!, role: "admin" }); // a fixed role needs no revision
```

A stale revision rejects with a `revision_mismatch` error (`isRevisionMismatch`):
someone else changed the data since you read it. Read it again and retry.

## Permissions

`orgs.getAccess({ orgId })` and `access.get()` return your role with
`can`, `canAll` and `canAny`. With a generated `config`, their keys are
typed:

```ts
const access = await goAuth.orgs.getAccess({ orgId });
if (access.can("projects.manage")) { /* … */ }
access.can("projects.mange"); // type error
```

`can` and friends are non-enumerable, so the object still serializes as the
server's JSON. A cache that copies plain objects (such as TanStack Query's
structural sharing) drops them; turn that copying off for access queries, or
use `hasPermission(access, key)`, `hasAllPermissions` and
`hasAnyPermission` on the plain data.

A typed access result is named in the generated config (`OrgAccess`,
`AppAccess`). Without one, name it from the client:
`OrgAccessOf<typeof goAuth>` and `AppAccessOf<typeof goAuth>`.

### Checking a method

Each method knows the permission go-auth's route checks before it runs,
read from go-auth's route table when the SDK is built. `canCall` (and
`access.canCall`) checks it, so you do not repeat the key:

```ts
const access = await goAuth.access.get();
access.canCall(goAuth.admin.users.ban); // goauth.app.users.ban
access.canCall(goAuth.admin.orgs.list); // admin-only route: isFullAccess

const orgAccess = await goAuth.orgs.getAccess({ orgId });
orgAccess.canCall(goAuth.orgs.update); // goauth.org.organization.update

endpointOf(goAuth.admin.users.ban)?.permission; // { scope: "app", key: "goauth.app.users.ban" }
```

- A method whose route checks no permission is allowed.
- An org route needs the org's access, an app route the app access;
  `canCall` throws on the wrong one.
- `key: null` marks the app routes only the full-access admin role may
  call, and the org routes any member may call.
- It is the route's own check. A handler can check more (a custom role can
  only grant keys it holds itself, and cannot edit its own grants), and
  go-auth checks every request.

### Roles and definitions

Role and permission lists carry the config's key types too:

- `roles.list()` returns roles whose `permissionKeys` are typed, so they go
  back into `roles.setPermissions` without a cast.
- `permissions.list()` returns definitions with a typed `key` when
  `isDeclared` is true. A definition the backend no longer declares keeps a
  plain string key.
- `systemKey` names go-auth's built-in roles: `"platform_admin" | "user"`
  for app roles, `"owner" | "admin" | "member"` in an org. Custom roles
  have none.

Two helpers follow go-auth's protection rules:

| helper | true for | meaning |
| --- | --- | --- |
| `isBuiltInRole(role)` | every role with a `systemKey` | go-auth refuses to rename, disable or delete it |
| `isFullAccessRole(role)` | `platform_admin`, an org's `owner` | holds every permission; its grants cannot be edited |

Every other role's grants can be set with `roles.setPermissions`.

## Your own routes

`goAuth.request` calls your own endpoints behind go-auth's middleware with the
same CSRF handling, cookies and error decoding, and a session-lost error signs
the store out:

```ts
const projects = await goAuth.request<Project[]>({ method: "GET", path: "/projects" });
await goAuth.request({ method: "POST", path: "/projects", body: { name } });
```

Caching and reloading that data is up to your app (an effect, a router
loader, TanStack Query): the SDK only sends the request.

When your route changes go-auth's data through the Go services, say what it
changes, and framework hooks showing that data reload as after the SDK's own
writes. A "join with a code" route that adds the user to an org:

```ts
await goAuth.request({ method: "POST", path: "/join", body: { code }, changes: [["orgs"]] });
```

`changes` takes cache key prefixes: `["sessions"]`, `["access"]`,
`["orgs"]`, `["org", orgId]` (that org and its members, invites, roles and
access), `["app"]` and `["admin"]`. They are emitted as a `changed` event
after the request succeeds (or fails with `revision_mismatch`), never sent
to the server. Changes made without a request from this client, such as a
billing webhook removing a member, still show only when that data reloads:
when it is shown again more than 5 seconds after it loaded, or on `refetch`.

`path` may also be an absolute URL. go-auth's credentials (its CSRF token,
the admin session header, forwarded cookies and `Origin`) go only to the base
URL's origin; a URL on another origin gets none of them, and fetch's default
`credentials`.

### `goAuth.fetch`

`request` sends JSON and decodes JSON. For anything else (an upload, a file
download) or a library that takes a `fetch`, `goAuth.fetch` has `fetch`'s
signature and adds the same handling:

```ts
const res = await goAuth.fetch("/api/avatar", { method: "POST", body: formData });

const csv = await (await goAuth.fetch("/api/reports.csv")).blob();

import createClient from "openapi-fetch";
const api = createClient<paths>({ baseUrl: "/api", fetch: goAuth.fetch });
// ky.create({ fetch: goAuth.fetch }), tRPC's httpBatchLink({ url, fetch: goAuth.fetch })
```

It differs from `request` where `fetch` would:

- The URL is used as given, not below `baseUrl`: `"/api/avatar"`, not
  `"/avatar"`. Only a URL on go-auth's origin gets go-auth's credentials;
  any other is a plain `fetch`. On a server, URLs must be absolute.
- The body is sent as given: no JSON encoding, no `Content-Type` added (so
  `FormData` gets its multipart boundary).
- The `Response` comes back unread, error statuses included: it never throws
  for a 4xx or 5xx. A go-auth error body (`{ error, message }`) is still
  reported as `requestError`, so a lost session signs the store out.
- It rejects only when `fetch` would (with `fetch`'s own error), or when the
  CSRF token cannot be fetched.
- There is no timeout: pass `signal: AbortSignal.timeout(ms)` for one.
- A rejected CSRF token is renewed and the request sent again, except when
  the body is a stream, which can only be read once: then the 403 comes
  back as the response.

## Server-side use

For a JS server, use [`@go-auth/ssr`](../../ssr/docs/guide.md): `getSession(request)` reads
the session safely in code that cannot write cookies, and
`createServerClient(request, { setCookie })` sets up everything below for
one request. This section is the mechanism underneath, for runtimes it does
not fit.

On the server there is no browser cookie jar. Give the client the incoming
request's cookies, and a `set` callback to relay the cookies go-auth sets:

```ts
const goAuth = createGoAuthClient({
  baseUrl: "https://api.example.com",
  origin: "https://app.example.com", // go-auth checks Origin on writes
  crossTab: false,
  cookies: {
    get: () => request.headers.get("cookie"),
    set: (setCookies) => setCookies.forEach((c) => response.headers.append("set-cookie", c)),
  },
});
```

Such a client sends the browser's CSRF cookie (`_csrf`, or the generated
config's name) as its token, so a write takes one request rather than two.
Without that cookie, or with a stale one, it asks go-auth for a token as a
browser does.

Create one client per incoming request. `baseUrl` must be an absolute URL
there: a path such as `"/api"` only resolves in a browser, and a request
made with one outside a browser fails with a `TypeError` that says so. The
`Cookie` / `Set-Cookie` parsing the client uses is exported from
`@go-auth/client/cookies` (`parseSetCookie`, `applySetCookies`, ...) for
adapters that need it.

go-auth may rotate the session's refresh token while answering a request. If
the `Set-Cookie` that carries the new token never reaches the browser, the
browser keeps a token the server has already rotated away and is signed out
on its next refresh. So:

- Call go-auth from code that can write cookies (route handlers, server
  actions, middleware) and pass `cookies.set`.
- A React Server Component cannot write cookies. Use it only to read state
  that the browser client then hydrates (`initialState`, or
  `GoAuthProvider`'s `initialState` in React). The SDK logs a warning once if go-auth sends a
  `Set-Cookie` that nothing relays.

## Administration with the user's own session

go-auth's `/admin/*` routes take the app session too. With app permissions
on, each route checks one permission against the signed-in user's app role:
the built-in `admin` role may call all of them, and a custom role only those
it grants (`goauth.app.users.read`, `goauth.app.users.ban`,
`goauth.app.roles.assign`, ...). `goAuth.admin` calls them with the app
session, so an operator role needs no separate sign-in:

```ts
const access = await goAuth.access.get();
if (access.can("goauth.app.users.read")) {
  const { users } = await goAuth.admin.users.list({ search: "ada", limit: 20 });
  const { count } = await goAuth.admin.users.count({ search: "ada" });
}

// Roles and their permissions (needs `appPermissionManagement`).
const role = await goAuth.admin.roles.create({
  slug: "support",
  name: "Support",
  permissionKeys: ["goauth.app.users.read", "goauth.app.users.ban"],
});
const access = await goAuth.admin.users.getAccess({ userId });
await goAuth.admin.users.setRole({ userId, role, access }); // sends both revisions
await goAuth.admin.users.setRole({ userId, role: "user" }); // a fixed role needs none
```

`admin.stats.registrations` and `admin.stats.logins` return one entry for
every UTC day of the range, with a count of 0 where go-auth recorded none,
so a chart needs no gap filling.

A call the role does not allow fails with a `GoAuthError` whose code is
`forbidden`. go-auth keeps organization oversight (`admin.orgs`,
`admin.users.orgs`) and `admin.permissions.library` for the protected
`admin` role (`access.isFullAccess`). `admin.orgs`, `admin.invites` and
`admin.roles` / `admin.permissions` follow the `organizations`, `invites`
and `appPermissionManagement` features.

## Admin client

For an admin panel with its own sign-in, use the admin client. It sends
`X-GoAuth-Session: admin`, so its cookies and session are separate from the
app's and both can be signed in at once. It lives in its own entry point:

```ts
import { createGoAuthAdminClient } from "@go-auth/client/admin";

const panel = createGoAuthAdminClient({ baseUrl: "/api", config: goAuthConfig });
await panel.signIn.email({ email, password }); // then panel.pending.verify(code)
const { users } = await panel.admin.users.list({ search: "ada", limit: 20 });
```

It takes the same generated `config` as the app client, for its features and
app permission keys.

## Organizations

`orgs.create({ name })` makes the slug from the name (`"Acme Inc."` →
`"acme-inc"`, see `orgSlug`) and, when go-auth reports it taken or reserved,
tries once more with a short random suffix. An empty `slug` (a blank
optional form field) counts as none. Pass a `slug` to choose it; its errors
are then yours to show.

## Other options

| option        | default      | purpose                                               |
| ------------- | ------------ | ----------------------------------------------------- |
| `fetch`       | global fetch | custom fetch implementation                           |
| `timeout`     | `15000`      | ms before a request fails with `GoAuthNetworkError`; `0` turns it off |
| `revalidateOnFocus` | `true` | reload the session when the tab comes back        |
| `credentials` | `"include"`  | fetch credentials mode                                |
| `cache`       | `"no-store"` | fetch cache mode; `null` omits it                     |
| `headers`     | —            | extra headers, or a function evaluated per request    |
| `onRequest`   | —            | hook before every request                             |
| `onResponse`  | —            | hook after every response                             |

Every method also takes a last `options` argument with `signal`, `headers`
and `fetchOptions`.

## Framework packages: `@go-auth/client/resources`

The data layer every framework package shares. Apps use it through their
framework's package (`@go-auth/react`'s hooks); you need it to write one.

- **`goAuthQueries`**: every piece of go-auth data a UI shows, as a `key`
  and a `load(client, signal?)`, with defaults (page sizes) included.
  `goAuthQueries.orgMembers(orgId, params)` gives `{ list, count }`;
  `goAuthQueries.org(orgId)` gives one query. A query that needs an id
  returns `null` without one, so a hook can skip loading.
- **Keys** are arrays, general to specific: `["org", orgId, "members",
  "list", { limit: 100 }]`. A key is the prefix of everything under it, so
  `["org", orgId]` covers the org and all its parts.
- **`changesOf(event)`** turns the client's `changed` event into the key
  prefixes a write changed: `refetch` (reload what is shown now) and `stale`
  (reload when next shown). Every write declares what it changes (its
  `changes` in the SDK's behavior table), so a new endpoint cannot be left out.
- **`ResourceCache`** (`resourceCacheOf(client)`) applies both: one load per key, reloads after writes,
  emptied on sign-in and sign-out (loads still in flight are aborted, since
  they were sent with the previous session), data shown again after 5
  seconds reloads in the background, and data unshown for 5 minutes is
  dropped.
- **`checkPermission`** and **`accessTargetOf`** are the `useCan` / `<Can>`
  logic over loaded access.
- **`prefetch(client, queries)`** loads queries on a server as plain
  `PrefetchedData` (`{ key, data, permissions? }` entries) for the browser;
  **`prefetchedValue(entry)`** gives an entry's value back with access
  checks restored, and **`cache.seed(key, data)`** puts it in the cache as
  loaded (skipped while a load for that key is in flight).
  `cache.generation` changes on every `signedIn` and `signedOut` event: data seeded
  under another generation belongs to another session.

A binding over `ResourceCache` connects it to its reactivity, and keeps
four rules:

1. Load only while someone is signed in: `resourceActive(query, authState)`.
2. Call `cache.ensure(query)` when a component mounts (an effect,
   `onMounted`), never while rendering. A server-rendered module-level
   client, and so its cache, is shared by every request.
3. Read `cache.snapshot(key)` (the same object until it changes) and
   `cache.subscribe(key, listener)` while the value is shown. During server
   rendering, show `LOADING` for an active query (it will load in the
   browser) and `IDLE` otherwise, so the page renders its loading state
   rather than an empty one.
4. Server data handed down (`prefetch`) is shown, on the server and in the
   first browser render, only while `cache.generation` is the one it arrived
   under, and is put in the cache with `seed` after mount, not while
   rendering. `@go-auth/react`'s `<GoAuthData>` is the reference.

`resourceConformance(adapter)` from `@go-auth/client/testing` checks a
binding against these rules (one request per key, nothing loaded while
signed out, reloads after writes, emptied on sign-out, loading on the
server). Give it your package's client factory and a way to mount a query,
and run each check with your test runner:

```ts
import { resourceConformance } from "@go-auth/client/testing";

for (const check of resourceConformance({ createClient, mount, renderOnServer })) {
  test(check.name, check.run);
}
```

`@go-auth/react` runs them in `test/conformance.test.tsx`; copy that file
when starting a new framework package.

## Testing your app

`@go-auth/client/testing` is a fake go-auth backend for your own tests
(Vitest, Jest, the Node test runner: it needs none of them). Give its
`fetch` to the client, answer the routes the test needs, and assert on the
requests it received:

```ts
import { createGoAuthClient } from "@go-auth/client";
import { apiError, json, mockFetch, signedIn, testOrganization } from "@go-auth/client/testing";

const backend = mockFetch({
  baseUrl: "/api",
  routes: {
    "GET /auth/orgs": json(200, { orgs: [testOrganization()], limit: 100, offset: 0 }),
    "POST /auth/orgs": apiError(409, "org_slug_exists"),
  },
});
const goAuth = createGoAuthClient({ baseUrl: "/api", fetch: backend.fetch, initialState: signedIn() });

// ... render the page, click "Create" ...
expect(backend.calls().map((r) => `${r.method} ${r.path}`)).toContain("POST /auth/orgs");
expect(backend.unmatched()).toEqual([]);
```

- Routes are `"METHOD /path"` below `baseUrl`. An array of replies answers
  in order and then repeats the last; a function builds a reply from the
  request (`{ method, path, search, headers, body }`). `backend.on(route,
  reply)` changes a route mid-test.
- `GET /auth/csrf-token` is answered for you, so writes work as against
  go-auth.
- A request without a route gets a `GoAuthError` with code
  `mock_unhandled` that names it, and is listed in `backend.unmatched()`.
  Pass `unmatched: "throw"` to make `fetch` reject instead.
- `signedIn(user?)` / `signedOut()` are `initialState` values, so a test
  starts settled without a `GET /auth/me`. `testUser`, `testSession`,
  `testOrganization` and `meResponse` build realistic values with your
  overrides.

Framework packages re-export it: `@go-auth/react/testing`,
`@go-auth/nextjs/testing`, `@go-auth/ssr/testing`.

## Compatibility

`GO_AUTH_VERSION` is the go-auth release this client was generated from.

## License

MIT
