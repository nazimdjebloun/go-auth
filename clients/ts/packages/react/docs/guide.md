# @go-auth/react

> Internal guide: the full reference for `@go-auth/react`, kept with the code
> and updated in the same change. It is not published (the package.json
> `files` list leaves `docs/` out) and is the source for the user
> documentation. The package README covers only the basics.

React bindings for [`@go-auth/client`](../../client/docs/guide.md): the client with typed hooks
attached (`goAuth.useAuth()`, `goAuth.useCan(...)`), a provider that loads the
session, `<AuthGate>` and `<Can>`, `useAction` for writes, and hooks for
organizations, sessions and administration that refresh after writes.

```sh
npm install @go-auth/react
```

This one package is all a React app installs. It includes
[`@go-auth/client`](../../client/docs/guide.md) and re-exports all of it (`errorMessage`,
`isGoAuthError`, the types), so import everything from `@go-auth/react`. It
also ships the `go-auth` command that writes the generated config:

```sh
go run ./cmd/describe | npx go-auth generate --out src/go-auth.config.ts
```

## Setup

Create the client once with this package's `createGoAuthClient`. It takes the
same options as `@go-auth/client`'s and returns the same client, with hooks
attached and typed by your generated config:

```ts
// lib/go-auth.ts
import { createGoAuthClient } from "@go-auth/react";
import { goAuthConfig } from "@/go-auth.config"; // written by `go-auth generate`

export const goAuth = createGoAuthClient({ baseUrl: "/api", config: goAuthConfig });
```

Then wrap the app in the provider:

```tsx
// main.tsx (Next.js: a client component used by the root layout)
import { GoAuthProvider, errorMessage } from "@go-auth/react";
import { goAuth } from "@/lib/go-auth";

<GoAuthProvider client={goAuth} onError={(err) => toast.error(errorMessage(err))}>
  <App />
</GoAuthProvider>;
```

The provider loads the current session once (`GET /auth/me`). `onError`
receives every [`useAction`](#writes-useaction) failure that has no
`onError` of its own: one place for error toasts. `messages` words error
codes your way (translations, friendlier text) for `useAction`'s
`errorMessage`, as `errorMessage(err, messages)` would. Sign-in and sign-out
reactions belong in the client's `on` option
(`on: { signedOut: ({ reason }) => ... }`, with `signOutMessage(reason)`).

The provider, `<AuthGate>` and `<Can>` are client components (`"use client"`),
so a Next.js server layout can render them directly.

### Server-rendered sessions

When the server already loaded the session ([`@go-auth/ssr`](../../ssr/docs/guide.md)'s
`getSession`), pass it as `initialState`. The page then renders signed in on
the server, and the browser starts settled without loading the session again:

```tsx
// app/layout.tsx (a server component)
import { getSession, initialStateOf } from "@go-auth/ssr";
import { headers } from "next/headers";

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const initialState = initialStateOf(await getSession(await headers(), { baseUrl: process.env.GOAUTH_URL!, config: goAuthConfig }));
  return (
    <html>
      <body>
        <GoAuthProvider client={goAuth} initialState={initialState}>{children}</GoAuthProvider>
      </body>
    </html>
  );
}
```

Pass it to the provider, not to `goAuth.store.hydrate()`. Client components'
modules, and so a module-level `goAuth`, are shared by every request a server
renders: a session put in that client's store would be shown to the next
visitor. The provider keeps `initialState` in React during server rendering
and seeds the client's store only in the browser. (`store.hydrate()` is
ignored outside a browser for the same reason.) `initialState` is read once,
when the provider mounts.

### Server-loaded data

The [data hooks](#loading-state) load in the browser. When the server loaded
the data already ([`@go-auth/ssr`](../../ssr/docs/guide.md)'s `prefetch`), `<GoAuthData>`
hands it to the hooks below it: they render with it on the server and in the
browser's first render, and the browser does not load it again.

```tsx
<GoAuthData data={data}>
  <TeamList /> {/* useOrganizations() renders the prefetched teams */}
</GoAuthData>
```

- It uses the provider's client, and needs the provider's `initialState`
  for the server render: signed out, hooks load nothing.
- A hook with no matching entry loads as usual.
- Writes reload the data as usual. Data a later server render brings
  replaces what the browser holds.
- After a sign-in or sign-out the hooks ignore it and load their own.
- Nested `<GoAuthData>` add to the data above them.

## The signed-in user

`goAuth.useAuth()` returns the client's auth state and re-renders when it
changes:

```tsx
function Greeting() {
  const { user, isLoading, isAuthenticated } = goAuth.useAuth();
  if (isLoading) return <Spinner />;
  if (!isAuthenticated) return <a href="/login">Sign in</a>;
  return <p>Hi {user.name}</p>;
}
```

| field | |
| --- | --- |
| `user`, `session` | the signed-in user and session, or `null` |
| `isLoading` | the session is not loaded yet |
| `isAuthenticated` | signed in; narrows `user` and `session` to non-null |
| `status` | `"loading"`, `"signedOut"`, `"twoFactorRequired"`, `"verificationRequired"` or `"signedIn"` |
| `twoFactor` | the pending sign-in code step, while `status` is `"twoFactorRequired"` |
| `verification` | the pending email verification, while `status` is `"verificationRequired"` |
| `notice` | `{ type: "emailVerified", email }` after a verification that started no session |
| `error` | the last network failure while loading the session, or `null` |

`user` has your client's exact user type (its role fields follow the
backend's features).

### Protected pages

`<AuthGate>` renders its children only for a signed-in user, and covers the
loading, failed-load and signed-out cases. It is router-agnostic: pass your
router's redirect as `signedOut`.

```tsx
import { AuthGate } from "@go-auth/react";

<AuthGate
  loading={<Spinner />}
  error={(err, retry) => <Alert>{errorMessage(err)} <button onClick={retry}>Try again</button></Alert>}
  signedOut={<Navigate to="/login" />}
>
  <Outlet />
</AuthGate>;
```

`error` is for a session that could not be loaded (offline, a 5xx), which is
not the same as signed out; without it, `signedOut` shows. Inside the gate,
`goAuth.useUser()` returns the user with no `null` check (it throws when
nobody is signed in).

### The sign-in page

A sign-in page renders the step from `status`. `goAuth.pending` sends the
code to whichever step is waiting, so one code form serves two-factor
sign-in, email verification and invitations:

```tsx
function Login() {
  const { status, notice } = goAuth.useAuth();
  if (status === "twoFactorRequired" || status === "verificationRequired") {
    return <CodeForm onSubmit={(code) => goAuth.pending.verify(code)} onResend={goAuth.pending.resend} onBack={goAuth.pending.cancel} />;
  }
  return <SignInForm verified={notice?.type === "emailVerified"} email={notice?.email} />; // calls goAuth.signIn.email(...)
}
```

Offer "resend" only when `verification.canResend` is true (an OAuth sign-in
waiting on verification cannot resend; the user signs in again). The
generated config's password policy checks a sign-up form before it is sent:
`goAuth.validatePassword(password)` returns go-auth's message, or `null`.

## Loading state

The data hooks below return `{ data, error, isLoading, refetch }` (list
hooks add [`total`](#pagination)):

- `data` is `undefined` until the first load and kept while a reload runs.
- `error` holds the last failed load. A failed load is not retried on its own;
  call `refetch()`.
- `isLoading` is true until the first value arrives.

The keys, loaders and reload rules come from `@go-auth/client/resources`,
shared with every go-auth framework package. Every component showing the
same data shares one request. The hooks load only
while signed in, and forget their data when the user signs in or out (or in
as someone else). They never load during server rendering: there a hook
that will load in the browser renders `isLoading: true`, so the page shows
its loading state rather than an empty list (unless
[`<GoAuthData>`](#server-loaded-data) holds the data). Data shown again after more than 5 seconds unshown (going
back to a page) appears at once and reloads behind; data nobody has shown for
5 minutes is dropped. Data
from your own routes (`goAuth.request`) is yours to load and cache: an
effect, a router loader or TanStack Query.

### Pagination

The list hooks (`useOrganizations`, `useOrgMembers`, `useOrgInvites` and the
admin lists) take go-auth's list parameters (filters, `offset`, `limit`,
`orderBy`, `orderDirection`) and return one page as `data`, plus `total`: how
many rows match the filters across every page.

```tsx
function Users() {
  const [offset, setOffset] = useState(0);
  const users = useAdminUsers({ search, offset, limit: 20 });
  // users.data: this page's rows; users.total: every matching account
  const pages = Math.ceil((users.total ?? 0) / 20);
  ...
}
```

`total` comes from the list's own `/count` route, sent alongside the page.
go-auth keeps counting separate because a count costs more than a page, so
the hook caches it by the filters alone: turning pages or re-sorting reuses
it, and only a new filter or a write counts again. `isLoading` is true until
both have arrived. Every page is cached under its parameters, so going back
to an earlier page shows it at once.

## Writes: useAction

`useAction` wraps a write with its pending state and error:

```tsx
import { useAction } from "@go-auth/react";

const ban = useAction(goAuth.admin.users.ban, { onSuccess: () => toast.success("Banned") });

<Button disabled={ban.isPending} onClick={() => ban.run({ userId })}>Ban</Button>
{ban.errorMessage && <p>{ban.errorMessage}</p>}
```

`run` never rejects: it resolves `{ ok: true, data }` or `{ ok: false, error }`,
and a failure goes to the hook's `onError`, else the provider's. The hook
also returns `error`, `errorMessage`, the last `data`, and `reset()`.
Any async function works, including your own `goAuth.request` calls.

Writes through the client reload the go-auth data they change, so a list
updates after `goAuth.orgs.create(...)` without extra code. A write that fails
with `revision_mismatch` reloads it too, since someone else changed it.

A route of yours that changes go-auth data through the Go services says what
it changes, and the hooks showing it reload the same way:

```tsx
const join = useAction((code: string) =>
  goAuth.request({ method: "POST", path: "/join", body: { code }, changes: [["orgs"]] }),
);
// useOrganizations() reloads after join.run(code) succeeds
```

## Permissions

The permission hooks are attached to the client and typed by the generated
config, so a misspelled key fails to compile:

```tsx
const canBan = goAuth.useCan("goauth.app.users.ban"); // true, false, or undefined while loading
const isOperator = goAuth.useCan(["goauth.app.users.read", "goauth.app.roles.read"], { any: true });
const canManage = goAuth.useOrgCan(orgId, "projects.manage");
const { data: access } = goAuth.useOrgAccess(orgId); // access?.can("projects.manage")

// Or pass the method: checked by the permission go-auth's route requires.
const canDelete = goAuth.useCan(goAuth.admin.users.delete); // goauth.app.users.delete
const canRename = goAuth.useOrgCan(orgId, goAuth.orgs.update); // goauth.org.organization.update
```

| hook | |
| --- | --- |
| `goAuth.useAppAccess()` | your app role (`isFullAccess` for go-auth's protected `admin` role) with `can`, `canAll`, `canAny` |
| `goAuth.useCan(permission, { any })` | one app check: a key, several keys, or a client method |
| `goAuth.useOrgAccess(orgId)` | your role in an organization, with `can()` |
| `goAuth.useOrgCan(orgId, permission, { any })` | one org check: a key, several keys, or a client method |
| `goAuth.useOrgMemberAccess(orgId, userId)` | a member's role and permissions (`orgPermissionManagement`) |
| `goAuth.useUserAppAccess(userId)` | another account's app role and permissions (`goauth.app.roles.read`) |

`<Can>` shows its children only when the check passes:

```tsx
import { Can } from "@go-auth/react";

<Can permission="goauth.app.roles.create">
  <NewRoleButton />
</Can>
<Can orgId={orgId} permission="projects.manage" fallback={<p>Read only</p>}>
  <NewProjectForm />
</Can>
<Can action={goAuth.admin.users.ban}>
  <BanButton />
</Can>
<Can action={goAuth.orgs.update} orgId={orgId}>
  <RenameOrgForm />
</Can>
```

`action` checks what go-auth's route for that method requires (see
[Checking a method](../../client/docs/guide.md#checking-a-method)); a method whose
route checks an org permission needs `orgId`, and throws without it.
The `<Can>` exported by the package takes plain string keys; `goAuth.Can`
is the same component with keys checked against the config:

```tsx
<goAuth.Can orgId={orgId} permission="projects.manage">
  <NewProjectForm />
</goAuth.Can>
```

 Several keys need all of them unless `any` is set. A
failed access load counts as denied; `<Can>` shows nothing while access
loads. The checks share the data `useAppAccess` and `useOrgAccess` load, so
they cost no extra requests. They only shape the UI: go-auth checks every
request again.

## Organizations and sessions

Two kinds of hooks, by what they need:

- Hooks typed by your config (`useAuth`, `useUser`, `useCan`,
  `useOrgCan`, `useAppAccess`, `useOrgAccess`, ...) are on the client:
  `goAuth.useCan(...)`. They take your permission keys and user type from
  the client, with no type arguments.
- Data hooks are plain imports (`useOrganizations()`, `useAdminUsers()`,
  ...): their data does not depend on your config, and they use the
  provider's client.

Hooks for the go-auth data most screens show:

| hook | data | reloads after |
| --- | --- | --- |
| `useOrganizations()` | your organizations | `orgs.create`, `update`, `delete`, `leave`, `invites.accept`, `members.*` |
| `useOrganization(orgId)` | one organization | any `orgs.*` write for that org but `orgs.invites.*` |
| `useOrgMembers(orgId)` | the members | any `orgs.*` write for that org but `orgs.invites.*` |
| `useOrgInvites(orgId)` | the invites | any `orgs.*` write for that org |
| `useOrgRoles(orgId)` | the roles | any `orgs.*` write for that org but `orgs.invites.*` |
| `useOrgPermissions(orgId)` | the permission definitions, for a role editor | any `orgs.*` write for that org but `orgs.invites.*` |
| `useSessions()` | your sessions and `currentSessionId` | `sessions.*`, `password.change`, `twoFactor.enable` |

`useOrganizations`, `useOrgMembers` and `useOrgInvites` are
[paged](#pagination) and load 100 rows (go-auth's largest page) unless you
pass a `limit`. `useOrgRoles` and `useOrgPermissions` load up to 100.
`goAuth.useOrgAccess` and `goAuth.useOrgMemberAccess` follow the same reload
rules as `useOrganization`. Pass `null` as the id to skip loading, for
example before a route parameter is known.

## Administration

These hooks read go-auth's `/admin/*` routes through `goAuth.admin`, with the
signed-in user's own session. go-auth allows each one by the user's app role,
so an operator role sees only what it grants; a refused load lands in `error`
with code `forbidden`. Writes go through `goAuth.admin.*`, and every admin
hook (and `useAppAccess`) reloads after any of them.

| hook | data | permission |
| --- | --- | --- |
| `useAdminUsers(params)` | one page of accounts, and `total` | `goauth.app.users.read` |
| `useAdminUser(userId)` | one account with session count, password flag, providers | `goauth.app.users.read` |
| `useAdminUserSessions(userId)` | an account's active sessions | `goauth.app.sessions.read` |
| `useAdminUserAuditLogs(userId, params)` | one page of audit events about an account, and `total` | `goauth.app.audit.read` |
| `useAdminUserOrgs(userId, params)` | one page of an account's organizations, and `total` | protected admin |
| `useAdminSessions(params)` | one page of every account's active sessions, and `total` | `goauth.app.sessions.read` |
| `useAdminAuditLogs(params)` | one page of the audit log, and `total` | `goauth.app.audit.read` |
| `useAdminStats()` | account and session totals | `goauth.app.stats.read` |
| `useAdminRegistrations(range)`, `useAdminLogins(range)` | sign-ups and sign-ins per UTC day, every day of the range (0 when none) | `goauth.app.stats.read` |
| `useAdminInvites(params)` | one page of signup invitations, and `total` | `goauth.app.invites.read` |
| `useAdminOrgs(params)` | one page of every organization, and `total` | protected admin |
| `useAdminOrg(orgId)`, `useAdminOrgMembers(orgId, params)` | any organization, and one page of its members with `total` | protected admin |
| `useAppRoles()` | every app role with its keys | `goauth.app.roles.read` |
| `useAppPermissions()` | every app permission definition, for a role editor | `goauth.app.permissions.read` |

The admin list hooks are [paged](#pagination); without a `limit` they load
go-auth's default page of 20. `useAppRoles`, `useAppPermissions` and
`useAdminUserSessions` load up to 100 items. Pass `null` for an id or range
to skip loading.

To change someone's role, pass the role and their access as the hooks
returned them; the client sends both revisions:

```tsx
const { data: access } = goAuth.useUserAppAccess(userId);
const setRole = useAction(goAuth.admin.users.setRole);

setRole.run({ userId, role, access: access! });
```

An admin panel with its own sign-in uses `createGoAuthAdminClient` from this
package (it takes the generated `config` too). Its administration methods live under `.admin` too, so the
administration hooks, `useAction` and `<AuthGate>` work with it,
and it has `useAuth`, `useUser` and `useUserAppAccess` attached. The app
permission hooks and `<Can>` need the app client.

## Testing

`@go-auth/react/testing` is a fake go-auth backend for your component tests
(see [`@go-auth/client`'s testing section](../../client/docs/guide.md#testing-your-app)):

```tsx
import { createGoAuthClient, GoAuthProvider } from "@go-auth/react";
import { json, mockFetch, signedIn, testOrganization } from "@go-auth/react/testing";

const backend = mockFetch({
  routes: {
    "GET /auth/orgs": json(200, { orgs: [testOrganization()], limit: 100, offset: 0 }),
    "GET /auth/orgs/count": json(200, { count: 1 }),
  },
});
const goAuth = createGoAuthClient({ baseUrl: "", fetch: backend.fetch, crossTab: false });

render(
  <GoAuthProvider client={goAuth} initialState={signedIn()}>
    <OrgSwitcher />
  </GoAuthProvider>,
);
expect(await screen.findByText("Acme")).toBeInTheDocument();
```

Create a client per test (or per file): its cache and auth state belong to
that client.

## License

MIT
