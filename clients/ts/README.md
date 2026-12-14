# go-auth TypeScript SDK

TypeScript packages for go-auth's browser HTTP API, in one pnpm workspace.
This file is the map: what the packages are, how they fit together and where
each kind of documentation lives. The user documentation is written
separately; everything in this folder is for working on the SDK.

## The packages

Four packages, all on one version (changesets `fixed` group):

| package | for | builds on | entry points |
| --- | --- | --- | --- |
| [`@go-auth/client`](./packages/client) | any JavaScript runtime with `fetch`: browsers, Node 22.12+, Bun, Deno, edge | nothing (no runtime dependencies) | `.`, `/admin`, `/cookies`, `/resources`, `/testing`, `/cli` |
| [`@go-auth/react`](./packages/react) | React 18+ apps | `client` | `.`, `/testing` |
| [`@go-auth/ssr`](./packages/ssr) | JS servers: route handlers, server actions, middleware, server-rendered pages | `client` | `.`, `/testing` |
| [`@go-auth/nextjs`](./packages/nextjs) | Next.js 16+ (App Router) | `react` and `ssr` | `.`, `/server`, `/testing` |

```
            @go-auth/client
             /           \
   @go-auth/react     @go-auth/ssr
             \           /
            @go-auth/nextjs
```

An app installs one package, the most specific for its framework. Each
package re-exports the ones below it, so a React app imports everything from
`@go-auth/react` and a Next.js app from `@go-auth/nextjs`.

| the app is | install |
| --- | --- |
| Next.js | `@go-auth/nextjs` |
| React without Next.js | `@go-auth/react` |
| server code on web-standard `Request` / `Headers` (route handlers, middleware, server rendering) | `@go-auth/ssr` |
| another framework, or plain JavaScript | `@go-auth/client` |

## What every package shares

- **The endpoints.** Every go-auth route is a client method named after its
  operation in go-auth's OpenAPI document (`orgs.members.list` is
  `goAuth.orgs.members.list`). `tools/gen` writes them from
  `openapi/openapi.json` into `packages/client/src/generated/`, which also
  records the go-auth release they match (`GO_AUTH_VERSION`).
- **The backend config.** `go-auth generate` turns the JSON of the Go
  program's `Config.Describe()` into a typed config file, so the client knows
  which features are on and which permission keys exist. Every package ships
  the `go-auth` command; the file imports from the most specific `@go-auth`
  package in the app's package.json.
- **The data layer.** Query keys, loaders, what each write changes and the
  cache live in `@go-auth/client/resources`. Framework packages connect it to
  their framework's reactivity rather than writing their own.
- **Testing helpers.** Each package's `/testing` entry has a `fetch` mock and
  fixtures for apps that test against the SDK without a server.

## Documentation

| file | what | audience |
| --- | --- | --- |
| `README.md` (this file) | the packages and how they fit together | working on the SDK |
| [`CONTRIBUTING.md`](./CONTRIBUTING.md) | layout, commands, generated code, tests, adding an endpoint, CI | working on the SDK |
| `packages/*/README.md` | what the package is, install, setup, entry points | published on npm with the package |
| `packages/*/docs/guide.md` | the package's full reference, every feature with examples | internal: not published, source for the user docs |
| `packages/client/src/endpoints/docs.md` | per-endpoint notes the generator adds to each method's JSDoc | generator input |

The guides:

- [`@go-auth/client`](./packages/client/docs/guide.md)
- [`@go-auth/react`](./packages/react/docs/guide.md)
- [`@go-auth/ssr`](./packages/ssr/docs/guide.md)
- [`@go-auth/nextjs`](./packages/nextjs/docs/guide.md)

Update a package's guide in the same change as the code it describes.

## Workspace

| path | what |
| --- | --- |
| `packages/` | the four packages |
| `tools/gen` | Go: writes the generated TypeScript from the OpenAPI document |
| `tools/testserver` | Go: a disposable go-auth for the contract tests |
| `tools/api-surface.ts`, `tools/check-packages.mjs` | API snapshots; publint, Are the Types Wrong and README links on the packed packages |
| `.changeset/` | pending version bumps |

CI is `.github/workflows/sdk.yml`. See [CONTRIBUTING.md](./CONTRIBUTING.md)
for the commands.
