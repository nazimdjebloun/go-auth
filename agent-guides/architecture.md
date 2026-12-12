# Architecture

## Layers

| Layer | Location | Responsibility |
|---|---|---|
| Public configuration | `config.go`, `config_*.go` | `Config` coordinates section files that own their types, options, defaults, and validation; cross-section checks stay in `config_validate.go` |
| Construction and wiring | `auth.go`, `wire_*.go` | Build repositories, services, middleware, handlers, and adapters |
| Public facade and capabilities | `facade_*.go`, `services.go`, `services_account.go`, `services_trusted.go` | Authentication flows, actor-bound self-service, authorized management, trusted primitives, and HTTP helpers |
| Public operation types | `api/` | Transport-neutral inputs, results, and sort types; imports `domain` |
| Route registration | `routes/`, `internal/httproutes/`, `mount.go` | Public canonical patterns, wrapped route entries, public lookup, and `http.ServeMux` registration |
| HTTP handlers | `internal/handler/` | Decode/encode HTTP, cookies, and thin service calls |
| Business logic | `internal/service/` | Authentication, sessions, passwords, verification, invites, admin, OAuth, organizations, 2FA, app/org permissions, and catalog sync |
| Extension points | `port/` | Public interfaces applications implement: mailer, OAuth provider, templates, password hasher |
| Internal dependencies | `internal/storage/` | Narrow repository, transaction, token-generator and recovery-queue interfaces services depend on |
| SQL repositories | `internal/sqlstore/` | PostgreSQL, MySQL, and SQLite persistence behind `internal/storage` interfaces |
| Schema | `internal/schema/` | Embedded schemas for all three SQL dialects |
| Migrations | `migrations.go`, `internal/migrations/`, `internal/migrationtool/`, `tools/migrations/` | Public schema operations, immutable dialect histories, verification/recovery, and maintainer authoring tools |
| Permission declarations | `permission/`, `internal/permissioncatalog/` | Distinct public app/org types and the validated merged catalog, built-ins, defaults, and fingerprint |
| Middleware | `internal/httpmw/` | Authentication, CSRF, CORS, rate limiting, cookies, organization checks, and live app/org permission checks |
| Request accessors | `middleware/`, `middleware/middlewaretest/` | Public read-only accessors over `internal/httpmw` (`Actor`, `User`, `Session`, `OrgID`, `OrgRole`) and test-only context builders |
| Adapters and support | `audit/`, `domain/`, `emailtemplate/`, `hasher/`, `mailer/`, `provider/`, `ratelimit/`, `internal/{token,crypto,keyring,otp,httperr}` | Domain types and built-in implementations |
| CLI | `cmd/goauth/` | Schema operations/exports, initial-admin seeding, and read-only `permissions catalog` (part of the root module) |
| HTTP contract tests | `tools/openapi/` | A separate module that drives every built-in route and checks each response's shape against a golden |

## Request flow

Canonical patterns live in the public `routes` package, one constant per
mounted route, which applications use to name a route. `wire_http.go` builds handlers
and middleware; `internal/httproutes` pairs enabled patterns with their exact
wrapped handlers. `Mount` registers them on a Go 1.22+ `*http.ServeMux`. Handlers
stay transport-focused and delegate business behavior to `internal/service`.
Services use `api` inputs and results and depend on narrow `internal/storage` interfaces;
SQL details stay in `internal/sqlstore`. `internal/storage` imports `api` for shared sort and
result shapes, while `api` never imports `port`, `internal/storage` or `internal/service`.

When present, middleware is ordered outer to inner:

```text
CORS → rate limit → CSRF token → CSRF origin check → authentication → handler
```

Public routes omit authentication. Admin and organization routes add their
role/membership checks at the appropriate inner boundary. CORS remains
outermost so preflight requests short-circuit before rate-limit accounting.

With app permissions enabled, admin operations use live app-permission checks
instead of the legacy `user.Role` gate. Protected app-admin checks guard
non-delegable administration. Follow the existing route policies in
`internal/httproutes` and the checks in `internal/httpmw/app_permissions.go` when
adding an operation; a cached user role is insufficient in this mode.

## Public use

Core operations have facade methods such as `Auth.Register` and `Auth.Login`.
`Auth.Services()` exposes authentication flows and authorized management through
root-owned capability interfaces. `Auth.Account(actor)` binds self-service to
an authenticated user/session and rechecks access on every call.
`Auth.Trusted()` exposes deliberately privileged backend primitives, including
session issuance without password authentication. Do not widen ordinary
capabilities to expose those primitives. Optional capabilities are nil when
their features are disabled.

`api.Actor` is attribution from trusted authentication, not an authorization
proof. `GetActor` validates a raw session; `Actor.ForOrg` only selects the org
for a subsequent check. `AuthorizeOrg` performs a live permission check and
returns `OrgScope`; application repositories must still constrain queries by
`scope.OrgID`.

HTTP integration uses `Auth.Mount`; custom routers can call
`Auth.Handler(pattern)` for an enabled wrapped route and must
populate `PathValue` for parameterized routes. The handler lookup sets
`Request.Pattern` for route-aware rate limiting. Applications protect their own
routes with `Auth` (`Protect`, `Handle`, guards, `RequireAuth`, `RequireCSRF`,
`RateLimit`, `CORS`), read the request with the `middleware` accessors, and call
service methods. New exports fail `TestPublicAPISurface` until accepted.

`WithTransport(TransportBrowser)` is the default. `TransportServices` constructs
Go services without browser HTTP wiring; it does not relax authentication,
verification, MFA or authorization policy. Application-owned transports supply
their own transport protections and trusted actor attribution.

## Permission catalogs and role grants

Declare business permissions through the existing
`WithAppPermissions(AppPermissionsConfig{Permissions: ...})` and
`WithOrgPermissions(OrgPermissionsConfig{Permissions: ...})` sections. Their
slices accept `permission.AppPermission` and `permission.OrgPermission`,
respectively. Keep scope placement enforced by the Go type system; do not add a
parallel registration option. Validation and internal built-in merging use the
same per-scope paths in `internal/permissioncatalog`.

Permission definitions are code-owned and synchronized automatically. All
built-ins are installed; application declarations cannot use the reserved
`goauth.app.*` or `goauth.org.*` prefixes. Org definitions are shared across orgs;
org roles and their grants remain tenant-scoped. Definition HTTP/service writers
and the CLI `permissions seed/update` commands have been removed. List/read and
role-grant management remain.

`Auth.InitializeAppPermissions` initializes protected app roles and the first
app-admin assignment for a trusted installation flow; it has no HTTP route.
It is separate from catalog synchronization. Checks and route guards take
typed declarations, resolve the running catalog, and read installed definitions
and current authority in SQL. The deprecated raw `PermissionKey` input still
passes through the same registry check. Unknown keys fail closed even for full
access roles; there is no permission-decision cache.

`DefaultFor` grants a permission to existing built-in role identities, not a
signup role or a role template. Valid targets are app `AppUser` and org
`OrgAdmin`/`OrgMember` in package `permission`. Existing roles receive defaults
only when the definition is first inserted. New orgs and first app-role
initialization read current code declarations; subsequent signup assignments do
not seed the global user role again. The SQL default tables retain insertion
receipts for diagnostics. Later syncs never restore revoked grants or bump role
revisions. See `security.md` for role boundaries and the permission guides for
the public API.

## Construction and synchronization

`New` clones/defaults/validates configuration before database work, checks the
already-migrated schema, constructs Redis/repositories/services, then synchronizes
permissions before HTTP wiring and the remaining workers start. Audit workers
can start during `buildServices`; sync failure must stop them and close owned
resources. Preserve borrowed SQL/Redis ownership.

`WithStartupTimeout(time.Duration)` lives in `config_app.go` and defaults to ten
seconds for SQL/schema/Redis construction and sync. `New` never runs migrations.
`goauth.SyncPermissions(ctx, cfg)` provisions the compiled catalog against an
already-migrated schema without starting workers; `auth.SyncPermissions(ctx)`
reconciles an existing instance. Explicit sync always reconciles, even when the
fingerprint matches.

Startup alone skips mutation locks/writes when the fingerprint matches. The
fingerprint includes the library release and the merged built-in/developer
catalog, metadata and defaults. A changed catalog takes the users-first guard,
then the catalog lock, rechecks the fingerprint and performs sorted additive
upserts in one transaction. Preserve IDs, grants and `is_enabled`; code updates
name/description. Retained undeclared keys are inert in that binary. Missing or
disabled declared rows and late defaults produce warnings even on the fast path.

## Transactions

Use `storage.TxManager` for multi-statement atomic behavior. Keep transaction
boundaries in the service layer and persistence mechanics in repositories.
Credential and token operations may require guarded compare-and-swap or atomic
claim semantics; read `security.md` before changing them.

SQL mechanics must handle all three dialects explicitly: placeholder rebinding
does not translate `ON CONFLICT` into MySQL `ON DUPLICATE KEY UPDATE`. Follow the
existing email-change and permission-catalog repositories.
