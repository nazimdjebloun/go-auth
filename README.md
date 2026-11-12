# go-auth

A self-hosted authentication and session library for Go. It runs inside your
application, stores data in your database, and exposes both an HTTP surface and
direct service APIs.

> **Pre-1.0:** Public Go APIs, route paths, configuration options, and JSON
> response shapes may change without a deprecation period until v1 is released.

## How it works

Configure go-auth in your Go backend, apply its database migrations, and mount
its authentication routes alongside your application routes. Your frontend
calls that backend for signup, login, verification, and session management.
Session credentials stay in HttpOnly cookies; HTTP responses tell the frontend
its next authentication `step`.

With email verification required, committed signup returns `step: "verify_email"`
even if the verification email attempt fails. `verificationDelivery` reports
`sent`, `not_sent`, or `failed`; offer verification resend after a failed attempt.
The account remains unverified and receives no session until the flow completes.

Use `Auth.Protect` on application endpoints, then add your ownership, role, or
permission checks. For tenant-owned routes with org permissions enabled, use
`Auth.ProtectOrgScope(pattern, key, handler)` or `Auth.ProtectActiveOrgScope` to
receive the authorized `OrgScope` directly. Applications with their own transport can call the same
operations through Go service APIs.

## What it includes

- Email/password and OAuth login, public or invited signup, and email verification
- Session and refresh-token rotation, idle expiry, and absolute lifetime limits
- Password recovery for accounts with an existing password, password changes,
  and OAuth-only account password setup after sign-in
- Optional [email-address changes](docs/guides/email-changes.mdx) with dual-mailbox
  confirmation, enabled through `WithSecurity(SecurityConfig{AllowEmailChange: true})`
- Optional email 2FA and mandatory admin-account 2FA by default
- Multi-tenant organizations, roles, invitations, and active-organization sessions
- Administrative user, session, organization, invitation, and audit-log APIs
- Opt-in [application roles and granular permissions](docs/guides/app-permissions.mdx),
  with one role per account and selective delegation of library actions
- Opt-in [organization roles and granular permissions](docs/guides/org-permissions.mdx),
  with custom roles, custom business permissions and one role per membership
- CSRF protection, route-specific rate limiting, and enumeration-resistant
  credential flows
- PostgreSQL, MySQL, and SQLite schemas embedded in the library
- Durable audit logs with a transactional outbox, retries, and dead-letter delivery
- Replaceable mailer, templates, OAuth providers, password hasher, rate-limit
  store, and audit sinks
- Optional [Redis integration](docs/guides/redis.mdx) for encrypted,
  version-validated session/token snapshots and distributed rate-limit and
  2FA notification counters; SQL remains the transaction authority

Permissions can be declared once in Go and used in typed guards:

```go
import "github.com/nazimdjebloun/go-auth/permission"

var ReadProjects = permission.App("app.projects.read", "Read projects", "View projects")
// Include in your existing NewConfig options:
goauth.WithAppPermissions(goauth.AppPermissionsConfig{
    Enable: true,
    Permissions: []permission.AppPermission{ReadProjects},
})
// Guard routes with auth.RequireAppPermission(ReadProjects).
```

Startup atomically synchronizes built-in and application declarations. Current code defaults apply at new-org creation; existing roles receive them only on a permission's first insertion, preserving revocations. Matching catalog fingerprints skip mutation locks and writes. `WithStartupTimeout` configures the shared construction deadline (default 10 seconds). Apply revision 6 before upgrading; see [migration instructions](docs/migrations.mdx) for enabled-state conflicts.

## Install

go-auth requires Go 1.26.10 or later.

```bash
go get github.com/nazimdjebloun/go-auth
```

## Local quick start

The examples folder has been removed from the current checkout. To try the
historical browser example, use the v0.5.3 release below; it runs that release
of the library. For current integrations, follow [Installation](docs/installation.mdx)
and [Use it in your backend](#use-it-in-your-backend). These commands use Bash
and OpenSSL; the [onboarding guide](docs/guides/onboarding.mdx) also covers PowerShell.

```bash
git clone --branch v0.5.3 https://github.com/nazimdjebloun/go-auth.git
cd go-auth

export DATABASE_URL='file:onboarding.db?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)'
export GOAUTH_SECRET="$(openssl rand -hex 32)"
go run ./cmd/goauth migrate --driver sqlite --dsn "$DATABASE_URL"
go run ./examples/onboarding
```

Open **http://localhost:8080**. Create an account, enter the eight-character
verification code printed by the development mailer, then enter its six-digit
2FA code. Choose **Make protected request**, then **Sign out**. The page handles
CSRF bootstrap/replacement and the explicit authentication `step`; session
credentials stay in HttpOnly cookies.

The example explicitly opens signup and enables verification and 2FA. Library
signup remains closed by default. `New` always checks connectivity and recorded
migration compatibility before workers start; it never applies migrations.
Keep the generated secret for later restarts of that database.

[First working application](docs/guides/onboarding.mdx) includes consuming-module
commands, PowerShell setup, the complete flow and first-admin setup for closed
installations. The [v0.5.3 example source](https://github.com/nazimdjebloun/go-auth/blob/v0.5.3/examples/onboarding/main.go) is the complete
configuration and HTTP integration, including graceful shutdown.

## Use it in your backend

Build a configuration with `NewConfig`, create an instance with `New`, and call
`Auth.Close` after your HTTP server shuts down. The
[integration guide](docs/guides/integration.mdx) covers HTTP integration. The main
configuration sections are:

- `WithApp`: application name, frontend base URL, environment, and database.
- `WithSecret`: your persistent application secret, with at least 32 random bytes.
- `WithAuthentication`: whether password and OAuth authentication are allowed.
- `WithRegistration`: signup methods, public or invited signup, and email verification.
- `WithBrowser`: public API origin, exact frontend origins, cookie delivery, and
  optional application CORS headers and methods.
- `WithTwoFactor`: optional or required email 2FA.

Inspect selected effective settings with `cfg.Describe()` before startup or
`auth.Describe()` after construction. Both return a detached, redacted report;
see [configuration inspection](docs/configuration.mdx#inspect-effective-configuration).
Validation returns a `*ConfigError` with all issues, stable codes and public
field paths; see [configuration errors](docs/configuration.mdx#configuration-errors).

`DatabaseConfig` requires exactly one connection source: `URL`, `DB`, or `Pool`.
Set `Driver` to `DriverPostgres`, `DriverSQLite`, or `DriverMySQL`; `Pool` requires
`DriverPostgres`. `NewConfig` rejects conflicting sources and unsupported drivers.
If an existing setup supplies both a URL and a borrowed handle, remove the unused
source; connection-source precedence is no longer supported.

Mount built-in routes and protect your own routes on the same server:

```go
// auth is a configured *goauth.Auth.
mux := http.NewServeMux()
if err := auth.Mount(mux); err != nil {
    return err
}

pattern := "GET /app/me"
mux.Handle(pattern, auth.Protect(pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    user := middleware.GetUserFromContext(r.Context())
    w.Header().Set("Content-Type", "application/json")
    _ = json.NewEncoder(w).Encode(map[string]string{"userId": user.ID})
})))

// CORS handles preflight before the mux selects a method-specific route.
handler := auth.CORS(mux)
```

This snippet uses `net/http`, `encoding/json`, and
`github.com/nazimdjebloun/go-auth/middleware`. Pass `handler` to your HTTP server.
`Protect` combines rate limiting, browser CSRF checks, session authentication,
and email-verification enforcement. Add ownership or permission checks inside
it before accessing application data. See [application routes](docs/guides/application-routes.mdx).

`RequireAuth` applies session authentication, transparent refresh and email
verification only. `Protect` adds CORS, route-aware rate limiting, CSRF and origin
checks. Nested authentication from the same `Auth` instance is reused within a
request. The [route helper reference](docs/guides/application-routes.mdx#route-helper-reference)
explains the complete and low-level wrappers.

For a custom router, use `handler, ok := auth.Handler("POST /auth/login")`.
The returned handler includes its middleware. Your router must populate
`PathValue` for built-in routes with parameters. See the
[integration contract](docs/guides/integration.mdx) for details.

An app and admin panel can call the same backend directly with independent
logins. The app uses the default context; the panel sends
`X-GoAuth-Session: admin` on every request. Configure both frontend origins and
the public API origin in `WithBrowser`. See [deployment](docs/guides/deployment.mdx).

Permission/role HTTP updates, grant replacement and deletion now require
`If-Match: "<revision>"`; the former `expectedRevision` body/query transports
are rejected. Stale tags return 412. Assignment operations retain their two
JSON revision fields. See the [app](docs/routes/authorization.mdx) and
[org](docs/routes/org-authorization.mdx) route references for migration details.

## Security and defaults

- Signup is closed by default. Enable the signup methods you need separately
  from the methods allowed for login.
- Browser routes require signed double-submit CSRF protection and origin checks.
  Clients obtain a token from `GET /auth/csrf-token` and send it on mutations.
- OAuth callbacks accept GET queries or URL-encoded POST bodies up to 64 KiB;
  multipart uploads are rejected before consuming state.
- OAuth links recheck and lock their initiating session after provider exchange,
  so revocation or reset committed before finalization prevents a new link.
- HTTPS and secure cookies are required outside development. HTTP is supported
  in `EnvironmentDev`; use a real mailer for deployed applications.
- Password hashing defaults to bcrypt at cost 12. Argon2id and versioned password
  peppering are opt-in. Passwords default to 8–128 Unicode code points with a
  letter and a digit; the selected algorithm's input limit also applies.
- Password hashing and verification share a default cap of four active operations
  per `Auth`. Configure `WithPasswordHashing(PasswordHashingConfig{Concurrency: ...})`; excess work returns
  `503 password_work_busy`. See [password work limits](docs/configuration.mdx#password-work-limits).
- Password changes invalidate outstanding reset links. Reset completion also
  invalidates any other outstanding reset links for that account.
- Record application-secret rotations with `WithSecurity`'s optional
  `SecretRotatedAt` timestamp (renamed from `PepperRotatedAt`;
  `WithPepperRotatedAt` was removed). Password-pepper rotation uses independent
  versioned keys. See [secret rotation](docs/security.mdx#secret-rotation-and-the-otp-pepper-timestamp).
- Password-confirmed account deletion rechecks the verified credential inside
  its transaction before removing account data.
- Password setup rechecks the exact code's purpose, ownership, hash, expiry and
  unused state when claiming it, after password hashing and database lock waits.
- Admin accounts require email 2FA by default. User 2FA can be optional or required.
- When email verification is required, unverified accounts must verify before
  accessing protected routes, including through an existing session.
- Fixed-role invitations recheck the issuer's current authority at acceptance
  and renewal, including account bans. Only an Owner can renew an Owner invitation.

See [configuration](docs/configuration.mdx) for every default and
[security](docs/security.mdx) for the guarantees and deployment requirements.

## Using the library without HTTP

Select `WithTransport(TransportServices)` to construct Go services without
browser origins, cookies, HTTP routes or HTTP rate-limit resources. Browser mode
is the default. Both modes retain the same credential and service authorization
policy. See [service-only backends](docs/guides/service-only.mdx) for setup,
transport responsibilities and unavailable-HTTP behavior.

`Auth` exposes facade methods for core operations. Import their input types from
`github.com/nazimdjebloun/go-auth/api`:

```go
result, err := auth.Login(ctx, api.LoginInput{
	Email:     email,
	Password:  password,
	IP:        clientIP,
	UserAgent: userAgent,
})
```

Use `auth.Services()` for credential/proof flows and authorized management.
Bind self-service with `auth.Account(actor)`; its profile, session, password,
provider, and organization operations derive their target from the authenticated
actor and check current access on every call. Low-level primitives, including
session creation by user ID, require the explicit `auth.Trusted()` accessor.
See the [capability inventory and API guide](docs/guides/service-capabilities.mdx).
Custom transports still supply credential delivery, rate limits, and applicable
browser protections.

Pass `api.Actor` into application services instead of full user/session objects.
Use `Auth.GetActor` for a raw session credential or `middleware.ActorFromContext`
after HTTP authentication. `OrgScope` includes session attribution;
`Auth.AuthorizeOrg` resolves a fresh scope for a business action. See
[actors and tenant scopes](docs/guides/integration.mdx#actors-and-tenant-scopes).

Repository test doubles implementing `port.UserRepository` must use the
`SetPasswordAndVerify(ctx, port.SetPasswordAndVerifyInput)` contract, which carries
the validated token hash and email as well as the new credential.

## Documentation

- [Installation](docs/installation.mdx) — prerequisites, drivers, CLI, and setup
- [Configuration](docs/configuration.mdx) — every option, default, and validation
  rule
- [Security](docs/security.mdx) — password hashing, peppers, tokens, CSRF, 2FA,
  and enumeration protection
- [Routes](docs/routes/) — HTTP methods, paths, authentication, and bodies
- [Schemas](docs/schemas.mdx) — tables, indexes, and driver differences
- [Migrations](docs/migrations.mdx) — separate auth history, adoption, exports, and recovery
- [Guides](docs/guides/) — authentication, sessions, organizations, OAuth,
  administration, rate limiting, and audit logs
- [Architecture](docs/architecture.mdx) — package boundaries, middleware, and
  transaction behavior
- [Error handling](docs/error-handling.mdx) — public error codes and statuses
- [Changelog](docs/changelog/index.mdx) — release history and upgrade instructions

The documentation is also published at
[go-auth.nimirixlabs.com](https://go-auth.nimirixlabs.com).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and verification steps.
See [TESTING.md](TESTING.md) for the full SQLite, PostgreSQL, and MySQL suites.

## License

[MIT](LICENSE)

For many permissions, group typed declarations into feature slices, then pass one
combined slice to each existing `WithAppPermissions` / `WithOrgPermissions` option.
See the [larger catalog and default-grant example](docs/guides/app-permissions.mdx#a-larger-catalog-the-with-pattern-and-defaults).
`DefaultFor(permission.AppUser)` grants one permission to the existing `user`
role once; `DefaultRoleSlug: "user"` separately selects the role for new accounts.
`testdata/permission_scope` contains intentionally invalid compiler fixtures, not
application seed data; see [testdata/README.md](testdata/README.md).

Boot skips catalog writes when its fingerprint matches. Explicit
`goauth.SyncPermissions(ctx, cfg)` always reconciles, including missing definition
rows. It preserves existing enabled state/grants and never restores revoked defaults
on existing definitions. See [rollout and recovery](docs/migrations.mdx).
