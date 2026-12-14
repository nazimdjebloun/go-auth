# Endpoint notes

What the SDK adds to an endpoint's generated JSDoc: what the method does
beyond sending its request (the auth store, defaults, retries), examples,
and the errors a caller usually handles. The generator
(`clients/ts/tools/gen`) appends each section below the operation's summary
from the OpenAPI document; a heading must be an operationId the SDK calls.

Keep a note to what the route's summary does not say. Run `pnpm generate`
after editing.

## signIn.email

Resolves with the next step; the auth store follows it.

```ts
const res = await goAuth.signIn.email({ email, password });
if (res.step === "two_factor" || res.step === "verify_email") {
  // render a code form; the store holds the step
  await goAuth.pending.verify(code);
}
```

@throws {GoAuthError} `credentials_invalid` (401) for a wrong email or
password, `user_banned`, `rate_limit_exceeded`.

## admin.signIn.email

The admin client's `signIn.email`. An admin sign-in always continues with an
emailed code (`step: "two_factor"`); finish it with `pending.verify(code)`.

## signUp.email

Same outcomes as `signIn.email`.

## signOut

Clears the auth store. An already expired session counts as signed out.

## getSession

Also refreshes the auth store.

## sessions.refresh

Rarely needed: go-auth already refreshes an expired session on any
authenticated request.

## sessions.revoke

Revoking this client's own session signs it out (`"revoked"`).

## sessions.revokeMany

Signs this client out when the list includes its own session.

## twoFactor.verify

Completes a sign-in challenge. Uses the auth store's challenge unless
`challengeId` is given (another tab, or a code link).

@throws {GoAuthError} `two_factor_code_invalid`, `two_factor_challenge_expired`.

## twoFactor.resend

Sends a new code for the challenge, the auth store's by default. `codeSent`
is `false` when the previous code is still valid.

## twoFactor.requestChallenge

For accounts without a password: emails the code that confirms
`twoFactor.enable` or `twoFactor.disable`.

## twoFactor.enable

Other sessions are signed out unless `keepOtherSessions` is `true`.

## account.changeName

Then reloads the signed-in user.

## account.delete

For accounts with a password. Signs this client out.

## account.requestDeletion

For accounts without a password: emails the code `account.confirmDeletion` takes.

## account.confirmDeletion

Signs this client out.

## password.change

Other sessions are signed out; this one stays.

## password.forgot

Always succeeds, whether or not the account exists.

## password.requestSet

Emails a code so an account without a password (OAuth only) can add one.

## password.confirmSet

`userId` defaults to the signed-in user; pass it when confirming from an
emailed link without a session.

## email.verify

Resolves `authenticated` when the code belongs to the signed-in
(verification-pending) account, otherwise `sign_in`: verifying never issues
a session, so after sign-up the user signs in. On `sign_in` the auth store
moves to `signedOut` with an `emailVerified` notice, so the sign-in page can
say why the user is back there.

## email.resendVerification

With `email`, requests a code for that address (no session needed);
without it, for the address the auth store holds after a `verify_email`
step, or else the signed-in account.

## email.change.confirm

Changes the address and signs out everywhere, this client included.

## invites.signUp

Creates the invited account and signs in. `confirmPassword` defaults to
`password`.

## oauth.authorizationUrl

Returns the URL. `oauth.start` fetches it and navigates there.

## oauth.linkUrl

Returns the URL. `oauth.link` fetches it and navigates there.

## oauth.inviteUrl

Returns the URL. `oauth.startInvite` fetches it and navigates there.
`code` is the invitation code from the email.

## oauth.verifyInvite

Uses the auth store's challenge unless `challengeId` is given.

## access.get

With `can()`, `canAll()`, `canAny()` and `canCall()`.

## orgs.create

The caller becomes the owner. Without a `slug` (or with an empty one), one
is made from the name (`orgSlug`); when go-auth reports it taken or
reserved, the call is retried once with a short random suffix.

## orgs.delete

Reloads the session when it was the active org.

## orgs.leave

Reloads the session when it was the active org.

## orgs.setActive

Reloads the session (`sessionChanged` fires).

## orgs.getAccess

With `can()`, `canAll()`, `canAny()` and `canCall()`.

## orgs.members.setRole

A fixed role (`"admin"`, `"member"`) goes to
`PATCH /auth/orgs/{orgId}/members/{userId}/role`; a permission role from
`orgs.roles.list` goes here, with the role's and the member's revisions.
Without org permission management, fixed roles only.

```ts
await goAuth.orgs.members.setRole({ member, role: "admin" });
await goAuth.orgs.members.setRole({ member, role: editorsRole });
```

@throws {GoAuthError} `revision_mismatch` (412) when the role or the
member's assignment changed since they were read; reload both and retry.

## orgs.members.getAccess

With `can()`, `canAll()`, `canAny()` and `canCall()`.

## orgs.roles.update

Takes the role as last read (`orgs.roles.list`); only the fields you pass change.

```ts
await goAuth.orgs.roles.update({ role, name: "Editors" });
```

@throws {GoAuthError} `revision_mismatch` (412) when someone changed the
role since it was read; reload and retry.

## orgs.roles.setPermissions

Takes the role as last read; replaces its keys.

## orgs.roles.delete

Takes the role as last read.

## admin.users.setRole

A fixed role (`"user"`, `"admin"`) goes to `PATCH /admin/users/{userId}/role`;
a permission role from `admin.roles.list` goes here, with the role's
revision and the assignment revision from `access` (`admin.users.getAccess`).
Without app permission management, fixed roles only.

```ts
await goAuth.admin.users.setRole({ userId, role: "admin" });
await goAuth.admin.users.setRole({ userId, role: supportRole, access });
```

@throws {GoAuthError} `revision_mismatch` (412) when the role or the user's
assignment changed since they were read; reload both and retry.

## admin.users.getAccess

With `can()`, `canAll()`, `canAny()` and `canCall()`.

## admin.stats.registrations

One entry for every UTC day of the range, 0 when none.

## admin.stats.logins

One entry for every UTC day of the range, 0 when none.

## admin.roles.update

Takes the role as last read (`admin.roles.list`); only the fields you pass change.

```ts
await goAuth.admin.roles.update({ role, isEnabled: false });
```

@throws {GoAuthError} `revision_mismatch` (412) when someone changed the
role since it was read; reload and retry.

## admin.roles.setPermissions

Takes the role as last read; replaces its keys.

## admin.roles.delete

Takes the role as last read.
