# Implementation Workflow

Follow this sequence for feature work.

1. **Explore the analogous feature.** Read its route, wiring, handler, service,
   port interfaces, repository, schema, tests, and documentation.
2. **Design the narrow port first.** A service should depend only on the reader,
   writer, counter, or transaction capability it uses, not an oversized composed
   repository.
3. **Implement business behavior in `internal/service`.** Use a per-method input
   struct for non-trivial operations. Carry actor IDs in that input when
   authorization or audit context requires them. Keep self-service on
   `Account(actor)`, ordinary flows/management on `Services()`, and privileged
   primitives on `Trusted()`; preserve the capability boundary.
4. **Use the established error contract.** User-facing failures use stable
   `domain.AuthError` codes. Infrastructure failures wrap their cause and must
   not be disguised as not-found or invalid-input errors.
5. **Use the right error category.** Map new HTTP domain errors in
   `domain/errors.go` and `internal/httperr/httperr.go`; keep the constructor/status
   inventory tests green. Static config failures use `ConfigIssue`; infrastructure
   and migration errors preserve their causes and `errors.Is`/`errors.As`
   identities instead of becoming domain errors.
6. **Keep handlers thin.** Decode camelCase JSON, call the service, use the shared
   error writer, and set cookies through middleware helpers.
7. **Wire the route explicitly.** Add the canonical pattern in the public
   `routes` package, then add the handler with its exact middleware chain in
   `internal/httproutes`. Name the constant by the package rules: `Admin...`
   for every `/admin/` path, otherwise a verb and its object (`ListSessions`,
   `CreateOrgInvite`). `TestRouteConstantsMatchMountedRoutes` and
   `TestRouteConstantNamesMarkAdministratorRoutes` enforce both, and the
   constant is public API, so add it to `testdata/public_api.golden` and show
   it beside the route in `website/content/docs/(go-auth)/routes/`. Credentials such as invite codes go
   in the body, never the query string, and a partial update is `PATCH`.
   A rate-limit config entry alone does not protect a route.
8. **Update persistence.** Change all three embedded schemas when the data model
   changes and implement the repository in `internal/sqlstore` behind a narrow
   port. Storage is SQL-only — there is no custom-repository extension point.
   Append reviewed migrations, snapshots and catalog/checksum metadata for all
   three dialects; never rewrite published history. `New` checks compatibility
   but does not migrate. Use transactions rather than manually coordinating
   dependent statements. See the migration rules below.
9. **Test behavior and failures.** Add service tests, handler tests for HTTP
   shape, repository tests for SQL invariants, and SQLite integration tests for
   end-to-end HTTP behavior when applicable.
10. **Update public documentation after behavior is green.** Verify signatures,
    defaults, error codes, and security claims directly from the implementation.
11. **Run the complete checks in the root Go module.** Follow `testing.md`;
    the root commands cover the library and `cmd/goauth`.

## Service rules

- Prefer `(Result, error)` over returning `*domain.AuthError` as the declared
  error type.
- Never collapse repository failure into absence. A database error is an
  internal failure, not a 404.
- Publish audit events according to the existing audit contract. Do not move an
  event outside a credential transaction that uses the durable audit outbox.
  Preserve enqueue failure policy separately from delivery failure policy.
- Reuse established helpers for transaction, credential, timing, and token
  invariants. Do not implement the same security rule independently in three
  call sites.

## Configuration and permissions

- Extend the existing per-section types/options, clone/default/validation paths,
  structured diagnostics and redacted descriptions together. Transport selection
  must not change credential or authorization policy.
- Add library permissions to `internal/permissioncatalog/builtins.go` using the
  same declaration mechanism as business permissions. Keep business declarations
  in the existing app/org config paths. Do not restore definition writers,
  runtime install/remove, wildcard flags or default-role templates.
- Preserve once-only insertion defaults and current-code defaults for new orgs.
  Sync never reconciles existing grant sets or changes role revisions. Test
  revocation persistence, undeclared/reappearing keys and delegation boundaries.
- Keep users-first lock ordering and sorted catalog upserts. Changes to sync must
  cover unchanged fingerprint behavior, concurrent instances, explicit repair,
  warnings and startup failure cleanup.

## Migration rules

- Use `tools/migrations` for reviewed authoring/checking and `internal/migrations`
  for runtime execution/recovery. Keep canonical SQL, dialect snapshots, checksums
  and catalog metadata consistent. Read [migration instructions](<../website/content/docs/(go-auth)/migrations.mdx>).
- Separate persistent `checks` from one-time `completionChecks`. Completion-only
  policies run before execution/verified repair completes, not ordinary startup
  verification or repeated apply; otherwise a later legitimate revocation can
  block startup.
- PostgreSQL/SQLite transactional failures and MySQL nontransactional DDL need
  distinct recovery tests. Use the runner's `sqliteRebuild` mechanism instead of
  issuing transaction/foreign-key PRAGMAs inside a migration.
- Revision 6 automatically rejects conflicting per-org enabled states before its
  journal entry or DDL. Preserve every grant while sharing definitions, the Redis
  `cache_version` columns, and former effective built-in role access. Do not
  replace rejection with silent enabled-state consolidation.
- Add populated upgrade and failure/repair tests for each dialect. When required
  test names change, update `.github/scripts/test_backends.py`; a normal test pass
  does not establish that the backend runner's required manifest still passes.
