# @go-auth/nextjs

go-auth for Next.js (App Router, Next.js 16+): the React bindings with
Next.js redirects for client components, and a server entry for server
components, server actions, route handlers and `proxy.ts`.

```sh
npm install @go-auth/nextjs
```

It includes [`@go-auth/react`](https://www.npmjs.com/package/@go-auth/react) and [`@go-auth/ssr`](https://www.npmjs.com/package/@go-auth/ssr) and
re-exports them.

## Entry points

| import | for | contents |
| --- | --- | --- |
| `@go-auth/nextjs` | client components | all of `@go-auth/react` (its `<GoAuthProvider>` extended), plus `<RequireAuth>`, `<GuestOnly>` |
| `@go-auth/nextjs/server` | server components, server actions, route handlers, `proxy.ts` | all of `@go-auth/ssr`, plus `createGoAuthServer` |
| `@go-auth/nextjs/testing` | tests | `@go-auth/client/testing`'s fake backend |

## Setup

```sh
go run ./cmd/describe | npx go-auth generate --out go-auth.config.ts
```

```ts
// lib/go-auth.ts: client components
import { createGoAuthClient } from "@go-auth/nextjs";
import { goAuthConfig } from "@/go-auth.config";

export const goAuth = createGoAuthClient({ baseUrl: "/api", config: goAuthConfig });
```

```ts
// lib/go-auth-server.ts: server code
import { createGoAuthServer } from "@go-auth/nextjs/server";
import { goAuthConfig } from "@/go-auth.config";

export const goAuthServer = createGoAuthServer({ baseUrl: "/api", config: goAuthConfig });
```

| where | use |
| --- | --- |
| server components | `getSession()`, `requireSession()`, `readOnlyClient()` (reads only) |
| server actions, route handlers | `client()` (stores go-auth's cookies through `cookies()`) |
| `proxy.ts` | `goAuthServer.proxy({ protect, guestOnly })` |
| the root layout | `initialState()`, for `<GoAuthProvider initialState={...}>` inside `<Suspense>`: the Promise as is, or awaited in an async server component |

## Documentation

Guides and the API reference are in the
[go-auth documentation](https://go-auth.nimirixlabs.com/docs/sdk/nextjs).
To work on this package, see [CONTRIBUTING.md](https://github.com/nazimdjebloun/go-auth/blob/main/clients/ts/CONTRIBUTING.md).

## License

MIT
