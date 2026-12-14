# Security-Sensitive Changes

Read the implementation, tests, and [the security documentation](<../website/content/docs/(go-auth)/security.mdx>)
before changing passwords, codes, tokens, sessions, OAuth credentials, CSRF,
rate limits, or account-enumeration behavior.

## General rules

- Use standard cryptographic packages and existing adapters. Do not design a new
  primitive when the repository already has one.
- Fail closed on malformed, missing, unknown-version, or unsupported security
  data. Preserve the public error shape so failure details do not become an
  enumeration oracle.
- Secrets and raw tokens must not be logged or persisted in plaintext.
- Keep purpose-derived keys separate. The application root secret, OTP pepper,
  OAuth encryption key, CSRF key, and optional password-pepper keys are not
  interchangeable.
- Rate limiting protects only routes that are actually wrapped by the
  rate-limit middleware.

## Actors, capabilities and transports

- Obtain `api.Actor` from `Auth.Authenticate` or `middleware.Actor`, never
  from client-supplied user/session IDs. An actor, `Actor.ForOrg`, access response
  or saved scope is not proof of continuing authority.
- Keep self-service bound through `Account(actor)` and revalidate session
  ownership/liveness and action policy on each call. `Trusted()` includes
  primitives such as session creation that do not authenticate credentials;
  never expose those through an ordinary service capability or HTTP body.
- `AuthorizeOrg` requires session-bound attribution and a live permission check.
  Tenant-owned repository queries still need the authorized org ID. A check and
  a subsequent application write do not form an atomic transaction by themselves.
- `TransportServices` removes browser adapters, not security policy. Custom
  transports own their request protections and attribution. For browser business
  routes, prefer the complete `Protect`/`ProtectOrgScope` chains; `RequireAuth`
  alone does not provide CSRF or rate limiting.

## Permission and role boundaries

- Check the running catalog before trusting stored grants. Undeclared keys deny
  and log an error, including for owner/platform administrator. Declared keys
  also require installed, enabled definitions. Disabled definitions warn and
  deny; sync preserves operational `is_enabled`.
- `SystemKey` identifies full-access `platform_admin` and org `owner`, not slug,
  display name or an enumerated grant set. Their metadata, grants and deletion
  remain protected. Built-in app `user` and org `admin`/`member` have editable
  grants but protected metadata/deletion.
- Baseline roles use an allow-list. App `user` can hold business permissions and
  no `goauth.*` permissions. Org `member` can additionally hold exactly
  `goauth.org.organization.read` and `goauth.org.members.read`. Enforce these
  boundaries in grant writes, live checks, effective access and delegation,
  including retained/direct-SQL grants and future library keys.
- `goauth.org.organization.delete` remains owner-only and cannot be delegated
  to any other role. Ownership transfer uses its existing identity checks.
  Preserve last-admin/last-owner, MFA, self-edit/self-assignment restrictions and
  delegation ceilings across grant editing, role assignments and invites.
- Defaults apply once when a definition is inserted and from current code at new
  org creation. Existing revocations survive sync and restarts. Do not bump role
  revisions while applying sync/migration defaults: pending invites capture them.
  Explicit operational grant edits retain their revision/conflict checks.
- Never delete retained definitions/grants at boot. An undeclared key is inert;
  re-declaring the same key restores surviving valid grants, subject to current
  role boundaries. Use a new key if the capability's meaning changes.
- Catalog sync preserves users-first ordering before the catalog lock; retain
  the established user-before-membership order in authorization mutations.

## Password pipeline

- bcrypt at cost 12 is the zero-configuration default. Argon2id and custom
  hashers are opt-in through `WithPasswordHasher`; `WithBcryptCost` only changes
  bcrypt's work factor.
- Stored hashes select a verifier by their self-identifying prefix. Unknown
  prefixes fail closed and must never fall back to the current hasher.
- Verification uses parameters embedded in the stored hash. Successful login
  may rehash through the current algorithm and parameters.
- Password peppering is off unless `WithPasswordPepper` is configured. An
  unpeppered write must bypass HMAC entirely.
- A peppered row selects exactly one persisted version. Never try every key.
  Rotation adds a version; it never replaces key material under an existing
  version.
- Keep all still-referenced pepper keys available. Startup validation must reject
  a configured keyring that cannot verify a stored version.
- Password replacement paths must use the shared guarded hash-and-version update.
  Preserve monotonic pepper versions and compare-and-swap protection so an older
  node cannot overwrite a concurrent or newer credential.

## Tokens and transactions

- Reset and verification tokens are one-time credentials. Consumption must be
  atomic with the state change it authorizes when retry or concurrency could
  otherwise reuse a token.
- Password reset/change and associated session revocation must preserve their
  current transaction boundary.
- Audit delivery uses a durable outbox. The record and its `audit_outbox`
  obligation are written inside credential transactions; the dispatcher claims
  and delivers them with retries and dead-lettering. `FailureMode` controls sink
  fan-out; `EnqueueFailureMode` decides whether a failed durable write blocks the
  operation (nil means fail-open). A nontransactional site cannot roll back an
  already completed mutation; do not claim fail-closed semantics there.

## Redis and SQL authority

- Redis caches encrypted/authenticated session/token snapshots only after live
  SQL version checks. Current user and permission state is not cached; locking
  and transactional reads bypass the snapshot cache.
- Preserve atomic `cache_version` changes with session/token mutations and keep
  those columns in migrations/rebuilds. Legacy records bypass caching. SQL
  failure must not authorize from a warm Redis snapshot.
- Preserve the distinct failure policies: snapshot caching can fall back to SQL,
  Redis rate limits fail closed, and 2FA notification counters are best-effort.
  The authoritative challenge attempt cap remains in SQL.

## Timing and enumeration

- Unknown-email and OAuth-only password login paths must use the shared real-KDF
  dummy verification mechanism.
- Public forgot-password and verification-resend requests use durable,
  account-independent enqueueing. Success is queue acceptance, not account
  existence or SMTP delivery. Do not add an account lookup or inline delivery
  fallback to the public enqueue path. The worker's missing-user reset path
  retains its dummy token/render/rolled-back-write work separately.
- Test which collaborators and branches execute; avoid brittle wall-clock timing
  assertions in ordinary CI.
