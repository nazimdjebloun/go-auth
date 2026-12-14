# Working on the TypeScript SDK

The `@go-auth/*` packages: a pnpm workspace in `clients/ts`. [README.md](./README.md)
is the map of the packages and the documentation. Each package has a short
README (published: what it is, install, setup, entry points) and a full
internal guide in `docs/guide.md` (not published). Update the guide in the
same change as the code it describes.

## Layout

| path | what |
| --- | --- |
| `packages/client` | the core. See below. |
| `packages/ssr` | server helpers over the client: sessions, read-only and cookie-relaying clients |
| `packages/react` | React bindings over the client and its data layer |
| `packages/nextjs` | `react` and `ssr` with Next.js specifics (`proxy`, `cookies()`, redirects) |
| `tools/gen` | Go program that writes the generated TypeScript from `openapi/openapi.json` |
| `tools/testserver` | a disposable go-auth for contract tests. Never expose it: `/__dev/mail` hands out every code. |
| `tools/api-surface.ts` | the public `.d.ts` of a package, for the API snapshot tests |
| `tools/check-packages.mjs` | publint and Are the Types Wrong on each packed tarball, and README links that work on npmjs.com (absolute only) |
| `packages/*/docs/guide.md` | each package's full internal guide |

`packages/client/src`:

| path | what |
| --- | --- |
| `generated/` | written by `tools/gen`: the endpoint tree (`endpoints.ts`), wire types, error codes, permissions, version |
| `endpoints/` | turns the endpoint tree into client methods. See [Endpoints](#endpoints). |
| `transport/` | requests: URLs, CSRF, cookies, deadlines, error decoding (`index.ts` is the `Transport`) |
| `store/` | the auth store: state, cross-tab sync, the effects endpoints apply |
| `client.ts`, `admin.ts`, `core.ts` | the app and admin clients, and what they share |
| `oauth.ts`, `pending.ts` | client members that send no request of their own: OAuth navigation, the code-step form |
| `resources/` | the data layer every framework package shares: query keys, loaders, what a write changes, the cache |
| `cli/` | `go-auth generate` |
| `testing.ts`, `mock.ts`, `conformance.ts` | `@go-auth/client/testing` |

Layering:

- `client` has no runtime dependencies and knows no framework. Anything two
  framework packages would both need (query keys, loaders, what a write
  changes, the cache, `prefetch`) belongs in `client/src/resources`.
- A framework package connects that layer to its framework's reactivity and
  adds what only its framework needs. It re-exports the package below it,
  so an app installs one package.
- Every package ships the same `go-auth` binary. Whichever copy the package
  manager links, the generated config imports from the most specific
  `@go-auth` package in the app's package.json.

## Commands

From `clients/ts`:

```sh
pnpm install
pnpm typecheck
pnpm test        # unit tests of every package (vitest projects unit:*)
pnpm lint        # ESLint: no `any` without a reason, no import cycles
pnpm build
pnpm check:packages   # after build: publint and attw on the packed tarballs, README links
pnpm dev         # rebuild on change
```

Typecheck and tests need no build: in the workspace, packages resolve each
other to their TypeScript source through the `@go-auth/source` export
condition. Two kinds of test read the build and skip or fail without it:
the API snapshots (`api.test.ts`, `exports.test.ts`) and the CLI bin tests.

Contract tests run `client` and `ssr` against a real go-auth. Start both
servers, then run them:

```sh
pnpm testserver           # every feature on, :8090
pnpm testserver:minimal   # optional features off, :8091
pnpm test:contract
```

`GOAUTH_FULL_URL` and `GOAUTH_MINIMAL_URL` point the tests elsewhere. On
Windows with Smart App Control, run the Go tools in WSL.

Dev tool versions are in the pnpm catalog (`pnpm-workspace.yaml`); a package
lists them as `"catalog:"`.

## Generated code

`pnpm generate` (`go run ./tools/gen`) reads go-auth's OpenAPI document
(`openapi/openapi.json` at the repository root) and writes:

- `packages/client/src/generated/endpoints.ts`: every operation the SDK
  calls, as a tree keyed by its operationId (`orgs.members.list` is
  `endpoints.orgs.members.list`), with its input type, result type, feature,
  permission and JSDoc. Feature names are the SDK's (`emailRegistration` is
  `registration`, `inviteSignup` is `invites`).
- `types.ts` (every component schema), `error-codes.ts`, `version.ts`.
- From the Go source, for what the document does not carry:
  `permissions.ts` (built-in permission keys), and
  `packages/client/test/generated/*` (error statuses, config names).

Run it after the OpenAPI document changes. Never edit the output: CI
regenerates with `-strict` and fails on any diff or warning. The generator's
own tests (`go test ./tools/gen`) compare against `tools/gen/testdata`;
`go test ./tools/gen -update` rewrites them after an intended change.

## Endpoints

A client method is a generated endpoint bound to the transport. Everything
about an endpoint that is not in the OpenAPI document is in one of three
files in `packages/client/src/endpoints/`:

- `behavior.ts`: what a method does beyond sending its request, keyed by
  operationId: `prepare` (defaults from the auth store, a role as last read
  into its id and revision), `map` (the result), `effect` (the auth store),
  `wrap` (a retry or a recovered error), `either` (one method over two
  routes; the other one is left off the client) and `changes` (the cached
  data a write changes). The table is checked against the generated tree:
  every write must declare `changes`, even if `"none"`.
- `signatures.ts`: `Overrides`, the methods whose public input, result or
  whole signature differ from the route's wire types (a union of sign-in
  outcomes, a role object instead of an id and revision, ...).
- `docs.md`: notes appended to a method's generated JSDoc: store effects,
  defaults, examples, the errors callers handle. A heading must be an
  operationId; the generator fails otherwise.

The client's type (`ClientOf` in `types.ts`) is derived from the tree and
the overrides; the methods of a turned-off feature, and groups left with
none, are absent. At runtime `bindTree` builds the same shape; a method of a
turned-off feature rejects with `GoAuthFeatureDisabledError`.

## Tests that guard the public surface

- `client/test/unit/drift.test.ts`: every operation in the OpenAPI document
  has an endpoint with the same method, path, feature and permission; each
  bound endpoint sends exactly the query parameters and body properties its
  operation declares; turned-off features reject without a request; every
  client method is an endpoint or a known helper, and every endpoint is
  reachable.
- `exports.test.ts` (client) and `api.test.ts` (other packages): the runtime
  exports of each entry, and the type surface as a snapshot
  (`__snapshots__/public-api.d.ts.snap`). Review the diff before updating it
  with `pnpm exec vitest run -u` in the package.
- `client/test/unit/generate.test.ts` writes `test/fixtures/go-auth.config.ts`,
  which `generated-types.test.ts` type-checks.
- `react/test/conformance.test.tsx`: the binding rules from
  `resourceConformance` (`@go-auth/client/testing`).

## Adding an endpoint

1. Add the route to go-auth (it then appears in the OpenAPI document), and
   run `pnpm generate`. The method exists on the client.
2. If it writes, say what it changes in `behavior.ts` (`changes`); the type
   check fails until you do.
3. If it does more than send its request (the auth store, a default, a
   different public signature), add its behavior, its override in
   `signatures.ts` and a note in `docs.md`.
4. If a UI shows its data, add a query to `goAuthQueries`
   (`src/resources/queries.ts`) and the hook in each framework package.

## Rules that are easy to break

- **The refresh cookie.** go-auth may refresh a session on any request and
  rotate its refresh token. Code that cannot write cookies (`getSession`,
  the read-only clients, Next.js's `readOnlyClient`) must never send the
  refresh cookie, and the read-only clients reject writes before sending
  them.
- **Shared module-level clients.** On a server, a module-level client is
  shared by every request. Nothing about a visitor may go into it while
  rendering: `store.hydrate()` is ignored outside a browser, the provider
  keeps `initialState` in React, and data hooks load only after mount.
- **`dedupe`.** A deduplicating read-only client keeps answers for its
  whole life. Use it only for a client that lives for one request with no
  writes. Next.js's `readOnlyClient()` gets one per request through React
  `cache`.
- **Next.js internals.** `nextjs/src/server/phase.ts` reads Next.js's
  internal work-unit store to tell a page render (cookies read-only) from an
  action or route handler. Next.js does not document it. When it cannot tell,
  it answers `undefined` and `client()` proceeds. `nextjs/test/server.test.ts`
  covers it; check it on every Next.js upgrade.
- **`next/navigation`.** Import it by the bare specifier. Under Turbopack,
  `next/navigation.js` breaks every route handler that imports the server
  entry (`nextjs/test/specifiers.test.ts`). For this reason the nextjs
  package uses `moduleResolution: "Bundler"`.
- **React versions.** `@go-auth/react` supports React 18, so it cannot use
  React 19's `use()`. Features that need it, such as `@go-auth/nextjs`'s
  provider accepting a Promise as `initialState`, go in the package that
  requires React 19.
- **Server data and the session.** Data handed down by `prefetch` is valid
  only for the cache generation it arrived under. A sign-in or sign-out
  bumps the generation, and the hooks load their own.

## A new framework package

- Depend on `@go-auth/client` (and `@go-auth/ssr` for server code), and
  re-export it.
- Use `ResourceCache` (`resourceCacheOf(client)`), not a cache of your own.
- Run `resourceConformance`: copy `react/test/conformance.test.tsx`.
- Support prefetched data: `react/src/data.tsx` and `useResource` in
  `react/src/resource.ts` are the reference.
- Add a `go-auth` binary that calls `main({ importFrom: "<your package>" })`
  from `@go-auth/client/cli`, add the package to `PACKAGES` in
  `client/src/cli/run.ts`, give its exports the `@go-auth/source` condition,
  and add its projects to the root `vitest.config.ts`.

## Releases

Changesets, with every `@go-auth/*` package on one version (`fixed` in
`.changeset/config.json`). Add a changeset with `pnpm changeset` in the
change that needs it. To release, run `pnpm version-packages` (it applies
the changesets, bumps the packages and writes the changelogs), commit and
push to main. `.github/workflows/sdk-release.yml` then sees versions npm
does not have yet and publishes them through npm trusted publishing (OIDC,
no stored token) with provenance, from the `npm` environment. Changesets
pushed without `pnpm version-packages` fail that workflow and publish
nothing; no version pull request is opened. Locally, `pnpm release` builds,
checks and publishes.

The first release, `0.1.0`, was published locally with `pnpm release`:
npm sets up trusted publishing only for a package that already exists.
Every later release goes through the workflow.

CI is `.github/workflows/sdk.yml`: the Go tooling (vet, golangci-lint,
generator golden tests, generated files up to date), then lint, build,
typecheck, unit tests, the package checks and the contract tests on Node 24,
and the unit tests again on Node 22.12 (the `engines` floor) and Node 26.
