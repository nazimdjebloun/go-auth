# Testing and Verification

Run all Go commands inside WSL. Start in the repository root unless a section
says otherwise.

## Root module

```sh
go vet ./...
go build ./...
go test ./... -count=1
```

Useful focused commands:

```sh
go test ./internal/service -count=1
go test ./integration -count=1
go test -run TestName ./internal/service -count=1
```

The CLI in `cmd/goauth` shares the root module and is covered by these commands.
The maintainer migration tool is covered too; its tests need readable Git
history. Documentation-only edits can be checked with reference verification
and `git diff --check` without rerunning the Go suite when no behavior changes.

## HTTP contract module

`tools/openapi` is its own Go module, so its tools never become go-auth
dependencies and root `./...` commands skip it. It drives every built-in route
on an in-process SQLite instance with every feature on, records the JSON shape
of each response in `testdata/shapes.json`, and fails when a route was never
exercised successfully. Run it whenever a handler, route or response type
changes:

```sh
cd tools/openapi
go test ./... -count=1
```

A failure lists each route whose shape changed. When the change is intended,
regenerate the golden with `go test ./... -update` and review its diff like
code. A new route needs a step in `routes_test.go`.

## Required backend evidence

Run through WSL, with dedicated PostgreSQL/MySQL services and the DSNs described
in [TESTING.md](../TESTING.md):

```sh
python3 .github/scripts/test_backends.py sqlite
python3 .github/scripts/test_backends.py postgres
python3 .github/scripts/test_backends.py mysql
```

For authorization, synchronization and transaction races, run the relevant
focused tests with `-race -count=25`, or the backend stress runner:

```sh
python3 .github/scripts/test_backends.py sqlite --stress --count 25
python3 .github/scripts/test_backends.py postgres --stress --count 25
python3 .github/scripts/test_backends.py mysql --stress --count 25
```

Stress mode runs at CPU settings 1 and 4, so each selected test runs twice the
requested count. The runner fails on missing required tests and unexpected
skips, not just assertion failures. Keep its required-test manifest current
when renaming/replacing tests. Artifacts live under `.test-results/<backend>/`.
When changing the runner, also run:

```sh
python3 -m unittest discover -s .github/scripts -p '*_test.py'
```

## Permission and migration regressions

- `config_permission_scopes_test.go` compiles intentionally invalid fixtures in
  `testdata/permission_scope`. Go skips `testdata` under `./...`; the explicit
  compile must fail for cross-scope placement. These files are not seeds.
- Catalog/service/startup tests cover validation, merged fingerprints and library
  upgrades, no-write unchanged boots, concurrent sync, explicit repair, warnings,
  current-code new-org defaults, once-only defaults and revocation persistence.
- Baseline escalation tests attempt every library key against user/member,
  including retained undeclared keys, and cover grants, assignments and invites.
  Extend these tests whenever adding a built-in or changing delegation policy.
- Migration changes require populated fixtures for each dialect, including
  pre-existing built-in copies, effective permissions before/after, enabled-state
  conflicts, rollback/dirty repair, and grant/revision/cache-version preservation.
  `TestPermissionMigrationDefaultPolicyMatchesBuiltins` guards the frozen
  revision-6 policy; once published, preserve its history when evolving defaults.
- Keep one-time completion checks separate from ongoing schema/data checks;
  ordinary verification must still pass after legitimate grant revocation.
- `TestMigrationLockTimeoutDuringPreparation` deterministically checks error
  identities; `compare_sqlite_lock_timeout.py` separately measures the existing
  bounded-wait test under parallel process load. Zero sampled failures does not
  establish that a flake is impossible.

## Redis coverage

Full SQL backend suites require `TestRedisUpgradePreservesPopulatedCredentials` even
without a live Redis server. Live Redis/Lua/outage tests are a separate run:
set `GOAUTH_REDIS_TEST_ADDR` to a disposable service and run
`bash .github/scripts/test_redis.sh`. Cluster/Sentinel/OOM topology instructions
and prerequisites are in [TESTING.md](../TESTING.md). Do not report SQL migration
coverage as live Redis integration coverage.

## Expectations

- Add tests with the implementation; do not weaken or delete a failing test to
  make a change pass.
- Cover failure, concurrency, malformed-input, and rollback paths, not only the
  happy path.
- Shared real-database fixtures default to SQLite. Use SQLite integration tests
  for real HTTP shape when no external service is required. Explicitly selecting
  PostgreSQL or MySQL with `GOAUTH_TEST_DRIVER` requires `GOAUTH_POSTGRES_DSN` or
  `GOAUTH_MYSQL_TEST_DSN`, respectively; missing configuration fails those
  fixtures. Some standalone server tests skip without their DSN. Use the
  backend runner in [TESTING.md](../TESTING.md) for required live-backend suites
  and unexpected-skip detection.
- Run `go test -race` for packages changed in concurrency-sensitive work.
- Run `gofmt` only on edited Go files, then verify the explicit list with
  `gofmt -l`.
- Report commands that were not run or environmental skips; do not imply a
  broader verification result than was actually obtained.
