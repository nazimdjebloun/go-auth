# Documentation Rules

## Source of truth

Code and tests define implemented behavior. Read them before editing prose. Do
not copy an old documentation claim into a new location without re-verifying
it.

Documentation must preserve precise modality: `must`, `should`, `may`, defaults,
failure behavior, and opt-in/opt-out status are not interchangeable.

## Documentation map

| Change | Update |
|---|---|
| Public setup or first-use experience | `README.md`, `docs/installation.mdx` |
| `With*` option, default, validation, or descriptions | `docs/configuration.mdx` and relevant config examples/tests |
| Service/actor capability boundaries | `docs/guides/service-capabilities.mdx`, `docs/guides/service-only.mdx`, `docs/guides/integration.mdx` |
| Permission declarations, defaults, or grants | Both app/org permission guides and both client permission guides |
| Route, method, authentication level, body, or cookie | `docs/routes/` and the relevant guide |
| Public error code | `docs/error-handling.mdx` |
| Table, column, index, or driver difference | `docs/schemas.mdx` |
| Schema rollout, preconditions, repair, or sync | `docs/migrations.mdx` and the relevant release changelog |
| Security guarantee or operator responsibility | `docs/security.mdx` |
| Package/layer/transaction design | `docs/architecture.mdx` |
| User workflow | the relevant file under `docs/guides/` |
| Test runner, fixtures, or backend requirements | `TESTING.md` and `agent-guides/testing.md` |

## Permission and migration accuracy

- Show declarations through the existing `WithAppPermissions` and
  `WithOrgPermissions` sections, with their distinct scoped permission slices.
  Built-ins are internal and automatically installed. Do not describe runtime
  definition creation or the removed CLI seed/update commands as supported.
- Explain `DefaultFor` as permission grants to existing built-in roles. It does
  not create a role or choose the signup role. Distinguish first-insertion grants
  for existing roles, current-code defaults for new orgs, and `DefaultRoleSlug`
  for app assignment; custom roles need explicit operational creation.
- Separate startup's fingerprint fast path from explicit `SyncPermissions`,
  which always reconciles. State that sync preserves enabled state and existing
  revocations, warns about disabled/missing definitions and late defaults, and
  never applies schema migrations.
- Verify role protection/allow-lists against `internal/permissioncatalog` and
  service tests. Do not describe all system roles as immutable grant sets or
  claim administrator access bypasses undeclared/disabled definitions.
- Verify release labels against `internal/release/version.go`, all three
  migration catalog headers, and `docs/changelog/`. Migration revision numbers
  and historical release filenames are not the current library version. Never
  rename published migrations to make historical labels look consistent.
- Explain automatic migration preconditions and MySQL dirty-state recovery from
  the executor/tests. Avoid adding a manual prerequisite for an automatic check,
  or claiming that structural verification proves a one-time backfill finished.

## README role

The README is the project landing page. Keep it concise and executable:

1. State what the library does and its stability.
2. Show installation and one minimal working setup.
3. Explain schema setup.
4. Summarize major features and security defaults.
5. Link to detailed documentation rather than duplicating it.

Compile or otherwise verify code examples where practical. A quick start that
silently omits a required mailer, driver, database migration, or security option
is defective even if each individual line compiles.

## Style

- Prefer direct factual language over marketing claims.
- Explain why and when; avoid restating signatures.
- Use actual exported names and current paths.
- Keep examples internally consistent, including imports, environment, database
  driver, origins, and required configuration.
- Update README and public docs in the same pass as a breaking public change.
