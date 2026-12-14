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

Use `Auth.Protect` on your own endpoints, then add ownership, role, or
permission checks. Applications with their own transport can call the same
operations through Go service APIs.

## What it includes

- Email/password and OAuth login, public or invited signup, and email verification
- Session and refresh-token rotation, idle expiry, and absolute lifetime limits
- Password recovery for accounts with an existing password, password changes,
  and OAuth-only account password setup after sign-in
- Optional [email-address changes](https://go-auth.nimirixlabs.com/docs/guides/email-changes) with dual-mailbox
  confirmation, enabled through `WithSecurity(SecurityConfig{AllowEmailChange: true})`
- Optional email 2FA and mandatory admin-account 2FA by default
- Multi-tenant organizations, roles, invitations, and active-organization sessions
- Administrative user, session, organization, invitation, and audit-log APIs
- An [OpenAPI 3.1 document](https://go-auth.nimirixlabs.com/docs/routes/openapi) of the routes your
  configuration mounts, for generated clients and API references
- Opt-in [application roles and granular permissions](https://go-auth.nimirixlabs.com/docs/guides/app-permissions),
  with one role per account and selective delegation of library actions
- Opt-in [organization roles and granular permissions](https://go-auth.nimirixlabs.com/docs/guides/org-permissions),
  with custom roles, custom business permissions and one role per membership
- CSRF protection, route-specific rate limiting, and enumeration-resistant
  credential flows
- PostgreSQL, MySQL, and SQLite schemas embedded in the library
- Durable audit logs with a transactional outbox, retries, and dead-letter delivery
- Replaceable mailer, templates, OAuth providers, password hasher, rate-limit
  store, and audit sinks
- Optional [Redis integration](https://go-auth.nimirixlabs.com/docs/guides/redis) for encrypted,
  version-validated session/token snapshots and distributed rate-limit and
  2FA notification counters; SQL remains the transaction authority

## Install

go-auth requires Go 1.26 or later. Build and deploy with the latest 1.26 patch
release for standard-library security fixes.

```bash
go get github.com/nazimdjebloun/go-auth
```

PostgreSQL's driver is registered by the library. For SQLite or MySQL, blank-import
`modernc.org/sqlite` or `github.com/go-sql-driver/mysql` in your program. See
[Installation](https://go-auth.nimirixlabs.com/docs/installation) for drivers and the CLI.

## Quick start

A minimal backend with public email/password signup, SQLite, and one protected
route:

```go
package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"

	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/middleware"
	_ "modernc.org/sqlite" // registers the SQLite driver
)

func main() {
	cfg, err := goauth.NewConfig(
		goauth.WithApp(goauth.AppConfig{
			Name:        "Quickstart",
			BaseURL:     "http://localhost:3000", // your frontend
			Environment: goauth.EnvironmentDev,
			Database: goauth.DatabaseConfig{
				URL:    os.Getenv("DATABASE_URL"),
				Driver: goauth.DriverSQLite,
			},
		}),
		goauth.WithSecret(goauth.Secret{Current: os.Getenv("GOAUTH_SECRET")}),
		// The frontend at BaseURL is allowed automatically; the API runs on its own origin.
		goauth.WithBrowser(goauth.BrowserConfig{APIURL: "http://localhost:8080"}),
		goauth.WithRegistration(goauth.RegistrationConfig{
			EmailPassword: true,
			AllowPublic:   true,
		}),
	)
	if err != nil {
		log.Fatal(err)
	}
	auth, err := goauth.New(context.Background(), cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close()

	mux := http.NewServeMux()
	if err := auth.Mount(mux); err != nil {
		log.Fatal(err)
	}

	// Handle registers the route with authentication and CSRF protection.
	auth.HandleFunc(mux, "GET /app/me", func(w http.ResponseWriter, r *http.Request) {
		actor, _ := middleware.Actor(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"userId": actor.UserID})
	})

	// Mount and Handle also register each path's OPTIONS preflight route.
	// JSONErrors answers unknown /auth/ and /admin/ paths and wrong methods
	// in go-auth's JSON error format instead of ServeMux's plain text.
	log.Fatal(http.ListenAndServe("localhost:8080", auth.JSONErrors(mux)))
}
```

Apply the auth schema, then start the server. `New` checks connectivity and the
recorded migration revision; it never applies migrations itself. Adding the
`goauth` CLI as a module tool keeps it on the same release as the library. Keep
the generated secret for later restarts against the same database.

```bash
go get -tool github.com/nazimdjebloun/go-auth/cmd/goauth

export DATABASE_URL='file:app.db?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)'
export GOAUTH_SECRET="$(openssl rand -hex 32)"
go tool goauth migrate --driver sqlite --dsn "$DATABASE_URL"
go run .
```

Try the flow with curl. Mutations need the CSRF token from `GET /auth/csrf-token`
and an allowed `Origin`:

```bash
JAR=cookies.txt
TOKEN=$(curl -s -c $JAR -b $JAR localhost:8080/auth/csrf-token | sed -E 's/.*"token":"([^"]+)".*/\1/')
curl -s -c $JAR -b $JAR -X POST localhost:8080/auth/register \
  -H 'Origin: http://localhost:3000' -H 'Content-Type: application/json' -H "X-CSRF-Token: $TOKEN" \
  -d '{"email":"a@example.com","name":"A","password":"Passw0rd123"}'
curl -s -b $JAR localhost:8080/app/me   # {"userId":"..."}
```

In `EnvironmentDev` without `WithMailer` or `WithEmail`, emails (verification,
2FA, invitations) are written to the log instead of being delivered. Configure a
real mailer before deploying. Signup is closed by default; this example opens it
explicitly.

## Use it in your backend

Build a configuration with `NewConfig`, create an instance with `New`, and call
`Auth.Close` after your HTTP server shuts down. The main configuration sections
are:

- `WithApp`: application name, frontend base URL, environment, and database.
- `WithSecret`: your persistent application secret, with at least 32 random bytes.
- `WithAuthentication`: whether password and OAuth authentication are allowed.
- `WithRegistration`: signup methods, public or invited signup, and email verification.
- `WithBrowser`: public API origin, exact frontend origins, cookie delivery, and
  optional application CORS headers and methods.
- `WithTwoFactor`: optional or required email 2FA.

`DatabaseConfig` requires exactly one connection source (`URL`, `DB`, or `Pool`)
and a `Driver`; `Pool` requires `DriverPostgres`. Validation returns a
`*ConfigError` listing every issue with stable codes and public field paths
([configuration errors](https://go-auth.nimirixlabs.com/docs/configuration#configuration-errors)).
`cfg.Describe()` and `auth.Describe()` return a redacted report of the effective
settings ([inspection](https://go-auth.nimirixlabs.com/docs/configuration#inspect-effective-configuration)).
See [Configuration](https://go-auth.nimirixlabs.com/docs/configuration) for every option and default.

### Protect application routes

`auth.Handle(mux, pattern, handler)` registers a route and wraps it with
`Protect`, so the pattern is written once; use `Protect` directly on other
routers. `Protect` combines CORS, route-aware rate limiting, browser CSRF and origin
checks, session authentication with transparent refresh, and email-verification
enforcement. It establishes identity only: add ownership or permission checks
inside it before accessing application data. `RequireAuth` is the
authentication layer alone. See [application routes](https://go-auth.nimirixlabs.com/docs/guides/application-routes).

Pass `api.Actor` into application services instead of full user/session objects.
Read it with `middleware.Actor` after HTTP authentication, or
`Auth.Authenticate(ctx, raw).Actor` for a raw session credential. See
[actors and tenant scopes](https://go-auth.nimirixlabs.com/docs/guides/integration#actors-and-tenant-scopes).

For a custom router, `handler, ok := auth.Handler(routes.Login)` returns a
built-in route with its middleware. Package `routes` names every route go-auth
mounts; `auth.Handler("POST /auth/login")` works the same. Your router must populate `PathValue` for
parameterized routes, under the names in the pattern: `{userID}`, `{sessionID}`,
`{orgID}`, `{inviteID}`, `{roleID}`, `{requestID}` or `{provider}`. See the
[integration contract](https://go-auth.nimirixlabs.com/docs/guides/integration).

An app and admin panel can call the same backend with independent logins. The
panel sends `X-GoAuth-Session: admin` on every request. Configure both frontend
origins and the public API origin in `WithBrowser`. See [deployment](https://go-auth.nimirixlabs.com/docs/guides/deployment).

### Permissions

Declare permissions once in Go, register them in the matching section, and reuse
the same values in guards:

```go
import "github.com/nazimdjebloun/go-auth/permission"

var (
	ReadReports    = permission.App("reports.read", "Read reports", "View reports")
	ExportInvoices = permission.Org("invoices.export", "Export invoices", "Download invoice CSVs")
)

// Add to your NewConfig options:
goauth.WithAppPermissions(goauth.AppPermissionsConfig{
	Enabled:     true,
	Permissions: []permission.AppPermission{ReadReports},
}),
goauth.WithOrganizations(goauth.OrganizationConfig{Enabled: true}),
goauth.WithOrgPermissions(goauth.OrgPermissionsConfig{
	Enabled:     true,
	Permissions: []permission.OrgPermission{ExportInvoices},
}),

// Guard routes:
auth.Handle(mux, "GET /reports", reports, goauth.AppPermission(ReadReports))

auth.HandleOrg(mux, "GET /orgs/{orgID}/invoices/export",
	func(w http.ResponseWriter, r *http.Request, scope goauth.OrgScope) {
		// Constrain every application query by scope.OrgID.
	},
	goauth.OrgPermission(ExportInvoices))
```

- Scope comes from the type: an org permission cannot be passed to an app guard.
- `New` synchronizes built-in and declared permissions at startup. Catalog
  changes are additive and preserve existing grants, revocations and enabled
  state. `goauth.SyncPermissions(ctx, cfg)` reconciles explicitly.
- `DefaultFor(permission.AppUser)` grants a permission to the existing built-in
  `user` role; it does not create roles or choose the signup role.
- Guards always run after authentication, so a request without a session gets
  `401`, never a misleading `403`. Other guards are `goauth.Admin()`,
  `goauth.OrgRole(role)` and `goauth.ActiveOrgRole(role)`.
- In browser mode, permission guards panic during route setup if the key
  is not declared in that instance's catalog, so a typo fails at startup instead
  of denying every request. A guard whose feature is off, such as
  `goauth.OrgRole` without `WithOrganizations`, panics there too. Access is still checked live on every request
  ([guard setup](https://go-auth.nimirixlabs.com/docs/guides/application-routes#permission-guard-setup)).
- App permissions need a one-time trusted [bootstrap](https://go-auth.nimirixlabs.com/docs/guides/app-permissions#bootstrap),
  for example `auth.Trusted().Auth.SeedAdmin` from your application.
- `goauth.ActiveOrgPermission` uses the session's active organization instead of
  the path. `Auth.AuthorizeOrg` performs the same check from Go code.

See the [app](https://go-auth.nimirixlabs.com/docs/guides/app-permissions) and [org](https://go-auth.nimirixlabs.com/docs/guides/org-permissions)
permission guides for roles, defaults, and larger catalogs.

### OpenAPI

`auth.OpenAPI()` returns an OpenAPI 3.1 document of the routes this
configuration mounts, built from the same route table and wire types as the
handlers. go-auth does not serve it; mount it yourself if you want it public:

```go
openAPI, err := auth.OpenAPIHandler()
if err != nil {
    log.Fatal(err)
}
mux.Handle("GET /openapi.json", openAPI)
```

`goauth openapi` prints the reference document with every feature on, also
committed as [`openapi/openapi.json`](openapi/openapi.json). See
[OpenAPI](https://go-auth.nimirixlabs.com/docs/routes/openapi).

## Using the library without HTTP

Select `WithTransport(TransportServices)` to construct Go services without
browser origins, cookies, HTTP routes or HTTP rate-limit resources. Browser mode
is the default. Both modes retain the same credential and service authorization
policy. See [service-only backends](https://go-auth.nimirixlabs.com/docs/guides/service-only).

Core operations have facade methods; import their inputs from
`github.com/nazimdjebloun/go-auth/api`:

```go
result, err := auth.Login(ctx, api.LoginInput{
	Email:     email,
	Password:  password,
	IP:        clientIP,
	UserAgent: userAgent,
})
```

- `auth.Services()`: credential/proof flows and authorized management.
- `auth.Account(actor)`: self-service bound to an authenticated actor; profile,
  session, password, email change, provider and organization operations
  recheck access on every call.
- `auth.Trusted()`: low-level privileged primitives, such as session creation
  by user ID.

See the [capability inventory](https://go-auth.nimirixlabs.com/docs/guides/service-capabilities). Custom
transports still supply credential delivery, rate limits, and applicable
browser protections.

## Security and defaults

- Signup is closed by default. Enable the signup methods you need separately
  from the methods allowed for login.
- Browser routes require signed double-submit CSRF protection and origin checks.
  Clients obtain a token from `GET /auth/csrf-token` and send it on mutations.
- With email verification required, signup returns `step: "verify_email"` even
  if the verification email fails; `verificationDelivery` reports `sent`,
  `not_sent`, or `failed`. Unverified accounts must verify before accessing
  protected routes, including through an existing session.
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
  per `Auth`; excess work returns `503 password_work_busy`. See
  [password work limits](https://go-auth.nimirixlabs.com/docs/configuration#password-work-limits).
- Password changes invalidate outstanding reset links. Reset completion also
  invalidates any other outstanding reset links for that account.
- Rotate the application secret without breaking sign-ins in progress by
  keeping the old one as `Secret.Previous`; after a leak, rotate without it and
  set `Secret.RotatedAt`. Password-pepper rotation uses independent versioned
  keys. See [secret rotation](https://go-auth.nimirixlabs.com/docs/security#secret-rotation).
- Password-confirmed account deletion rechecks the verified credential inside
  its transaction before removing account data.
- Password setup rechecks the exact code's purpose, ownership, hash, expiry and
  unused state when claiming it, after password hashing and database lock waits.
- Admin accounts require email 2FA by default. User 2FA can be optional or required.
- Fixed-role invitations recheck the issuer's current authority at acceptance
  and renewal, including account bans. Only an Owner can renew an Owner invitation.

See [security](https://go-auth.nimirixlabs.com/docs/security) for the guarantees and deployment requirements.

## Upgrading

Read the [changelog](https://go-auth.nimirixlabs.com/docs/changelog) for each release's upgrade steps.
Notable recent changes:

- The current schema is revision 7 (token lookup indexes). Apply it before
  starting the new release; see [migration instructions](https://go-auth.nimirixlabs.com/docs/migrations#revision-7-token-lookup-indexes).
  Upgrading from revision 5 also applies revision 6 (permissions as code); see
  [its instructions](https://go-auth.nimirixlabs.com/docs/migrations#revision-6-permissions-as-code) for
  enabled-state conflicts.
- Permission guards and scope helpers take typed `permission.AppPermission` /
  `permission.OrgPermission` values instead of string keys. Definition HTTP
  writers and the CLI `permissions seed/update` commands were removed.
- Permission/role HTTP updates, grant replacement and deletion require
  `If-Match: "<revision>"`; the former `expectedRevision` body/query transports
  are rejected and stale tags return `412 revision_mismatch`. See the [app](https://go-auth.nimirixlabs.com/docs/routes/authorization)
  and [org](https://go-auth.nimirixlabs.com/docs/routes/org-authorization) route references.
- `DatabaseConfig` no longer accepts both a URL and a borrowed handle; remove the
  unused source.
- `PepperRotatedAt` was renamed to `SecretRotatedAt`; `WithPepperRotatedAt` was removed.
- The public API is narrower: `middleware` only reads the authenticated request,
  `port` only holds the extension points (`Mailer`, `OAuthProvider`,
  `TemplateProvider`, `Hasher`), and the repository interfaces and `token`
  package are internal. See the [v0.5.6 changelog](https://go-auth.nimirixlabs.com/docs/changelog/v0.5.6).

## Documentation

- [Installation](https://go-auth.nimirixlabs.com/docs/installation) — prerequisites, drivers, CLI, and setup
- [Configuration](https://go-auth.nimirixlabs.com/docs/configuration) — every option, default, and validation
  rule
- [Security](https://go-auth.nimirixlabs.com/docs/security) — password hashing, peppers, tokens, CSRF, 2FA,
  and enumeration protection
- [Routes](https://go-auth.nimirixlabs.com/docs/routes) — HTTP methods, paths, authentication, and bodies
- [OpenAPI](https://go-auth.nimirixlabs.com/docs/routes/openapi) — the OpenAPI 3.1 document, serving it,
  and generating clients
- [Schemas](https://go-auth.nimirixlabs.com/docs/schemas) — tables, indexes, and driver differences
- [Migrations](https://go-auth.nimirixlabs.com/docs/migrations) — separate auth history, adoption, exports, and recovery
- [Guides](https://go-auth.nimirixlabs.com/docs/guides/onboarding) — authentication, sessions, organizations, OAuth,
  administration, rate limiting, and audit logs
- [Architecture](https://go-auth.nimirixlabs.com/docs/architecture) — package boundaries, middleware, and
  transaction behavior
- [Error handling](https://go-auth.nimirixlabs.com/docs/error-handling) — public error codes and statuses
- [Changelog](https://go-auth.nimirixlabs.com/docs/changelog) — release history and upgrade instructions

The documentation is also published at
[go-auth.nimirixlabs.com](https://go-auth.nimirixlabs.com).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and verification steps.
See [TESTING.md](TESTING.md) for the full SQLite, PostgreSQL, and MySQL suites.
`testdata/permission_scope` contains intentionally invalid compiler fixtures, not
application seed data; see [testdata/README.md](testdata/README.md).

## License

[MIT](LICENSE)
