# @go-auth/ssr

go-auth from a JS server: route handlers, server actions, middleware and
server-rendered pages. Framework packages (`@go-auth/nextjs`, ...) build on
it, and it works on its own in any runtime with web-standard `Request` /
`Headers` (Node 22.12+, Deno, Bun, edge runtimes).

```sh
npm install @go-auth/ssr
```

It includes [`@go-auth/client`](https://www.npmjs.com/package/@go-auth/client) and re-exports all of it.

## Which function

It depends on whether the code can set cookies on its response. go-auth may
refresh a session on any request and rotate its refresh token; a new cookie
that never reaches the browser signs the user out later. Code that cannot
write cookies therefore never sends the refresh cookie.

| function | for | cookies |
| --- | --- | --- |
| `getSession` | who is signed in, in a server-rendered page (cannot set cookies) | sends the session cookie only |
| `createReadOnlyClient` | more reads in such a page; writes are rejected | sends the session cookie only |
| `createServerClient` | everything, in route handlers, server actions and middleware | forwards the browser's cookies, relays go-auth's `Set-Cookie` |
| `refreshSession` | middleware's session check, refreshing an expired session | forwards the browser's cookies, relays go-auth's `Set-Cookie` |
| `initialStateOf` | the session for the browser client's `initialState` | none |
| `prefetch` | go-auth data for the browser's data hooks | (the client's) |

The admin panel's session has the same functions (`getAdminSession`,
`createReadOnlyAdminClient`, `createServerAdminClient`,
`refreshAdminSession`).

```ts
import { getSession } from "@go-auth/ssr";
import { goAuthConfig } from "./go-auth.config";

const result = await getSession(request, { baseUrl: process.env.GOAUTH_URL!, config: goAuthConfig });
// result.status: "signedIn" | "signedOut" | "refreshRequired" | "verificationRequired"
```

## Entry points

| import | contents |
| --- | --- |
| `@go-auth/ssr` | the functions above, `parseSetCookie` and the cookie helpers, and all of `@go-auth/client` |
| `@go-auth/ssr/testing` | `@go-auth/client/testing`'s fake backend |

## Documentation

Guides and the API reference are in the
[go-auth documentation](https://go-auth.nimirixlabs.com/docs/sdk/ssr).
To work on this package, see [CONTRIBUTING.md](https://github.com/nazimdjebloun/go-auth/blob/main/clients/ts/CONTRIBUTING.md).

## License

MIT
