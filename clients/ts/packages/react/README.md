# @go-auth/react

React bindings for [`@go-auth/client`](https://www.npmjs.com/package/@go-auth/client): the client with typed hooks
attached (`goAuth.useAuth()`, `goAuth.useCan(...)`), a provider that loads the
session, `<AuthGate>` and `<Can>`, `useAction` for writes, and data hooks for
organizations, sessions and administration that reload after writes.

```sh
npm install @go-auth/react
```

It includes `@go-auth/client` and re-exports all of it, so a React app
imports everything from here. Next.js apps install
[`@go-auth/nextjs`](https://www.npmjs.com/package/@go-auth/nextjs) instead.

## Setup

```sh
go run ./cmd/describe | npx go-auth generate --out src/go-auth.config.ts
```

```ts
// lib/go-auth.ts
import { createGoAuthClient } from "@go-auth/react";
import { goAuthConfig } from "@/go-auth.config";

export const goAuth = createGoAuthClient({ baseUrl: "/api", config: goAuthConfig });
```

```tsx
// main.tsx
import { GoAuthProvider } from "@go-auth/react";
import { goAuth } from "@/lib/go-auth";

<GoAuthProvider client={goAuth}>
  <App />
</GoAuthProvider>;
```

```tsx
function Greeting() {
  const { user, isLoading, isAuthenticated } = goAuth.useAuth();
  if (isLoading) return <Spinner />;
  return isAuthenticated ? <p>Hi {user.name}</p> : <a href="/login">Sign in</a>;
}
```

## Entry points

| import | contents |
| --- | --- |
| `@go-auth/react` | `createGoAuthClient`, `GoAuthProvider`, `GoAuthData`, `AuthGate`, `Can`, `useAction`, the data hooks, and all of `@go-auth/client` |
| `@go-auth/react/testing` | `@go-auth/client/testing`'s fake backend, for component tests |

## Documentation

Guides and the API reference are in the
[go-auth documentation](https://go-auth.nimirixlabs.com/docs/sdk/react).
To work on this package, see [CONTRIBUTING.md](https://github.com/nazimdjebloun/go-auth/blob/main/clients/ts/CONTRIBUTING.md).

## License

MIT
