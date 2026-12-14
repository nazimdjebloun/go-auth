# @go-auth/client

The TypeScript client for [go-auth](https://github.com/nazimdjebloun/go-auth)'s
browser HTTP API. It has no runtime dependencies and runs anywhere `fetch`
exists: browsers, Node 22.12+, Bun, Deno and edge runtimes. ES modules only.

Every go-auth route is a method named after its operation in go-auth's
OpenAPI document (`orgs.members.list` is `goAuth.orgs.members.list`). The
client handles CSRF tokens, cookie sessions, `If-Match` revisions and error
decoding, and keeps an observable auth state that framework packages build
on.

```sh
npm install @go-auth/client
```

Using a framework? Install its package instead. It includes this client and
re-exports all of it:

| app | install |
| --- | --- |
| React | [`@go-auth/react`](https://www.npmjs.com/package/@go-auth/react) |
| Next.js | [`@go-auth/nextjs`](https://www.npmjs.com/package/@go-auth/nextjs) |
| Another JS server | [`@go-auth/ssr`](https://www.npmjs.com/package/@go-auth/ssr) |
| Anything else | `@go-auth/client` |

Every `@go-auth/*` package is released under the same version.

## Setup

Generate the client's config from your Go backend's `Config.Describe()`
output:

```sh
go run ./cmd/describe | npx go-auth generate --out src/go-auth.config.ts
```

```ts
import { createGoAuthClient } from "@go-auth/client";
import { goAuthConfig } from "./go-auth.config";

export const goAuth = createGoAuthClient({ baseUrl: "/api", config: goAuthConfig });

await goAuth.signIn.email({ email, password });
```

The config types the client by your backend: methods for features it has
off disappear, permission keys and OAuth provider names are checked, and the
module exports the app's `User`, `AppAccess` and `OrgAccess` types.

## Entry points

| import | contents |
| --- | --- |
| `@go-auth/client` | `createGoAuthClient`, errors and their helpers, the types |
| `@go-auth/client/admin` | `createGoAuthAdminClient`, for an admin panel with its own sign-in |
| `@go-auth/client/cookies` | `Cookie` / `Set-Cookie` parsing, for server adapters |
| `@go-auth/client/resources` | the data layer framework packages share (queries, cache, invalidation, `prefetch`) |
| `@go-auth/client/testing` | a fake go-auth backend for tests, and `resourceConformance` for framework packages |
| `@go-auth/client/cli` | the `go-auth generate` command the packages' `go-auth` binaries run |

## Documentation

Guides and the API reference are in the
[go-auth documentation](https://go-auth.nimirixlabs.com/docs/sdk/client).
To work on this package, see [CONTRIBUTING.md](https://github.com/nazimdjebloun/go-auth/blob/main/clients/ts/CONTRIBUTING.md).

## License

MIT
