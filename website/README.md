# go-auth website

The documentation site for go-auth and its TypeScript SDK, built with
[Fumadocs](https://fumadocs.dev) on Next.js. The site and its content live
together here; this folder is the source of truth for the documentation.

## Where things are

| Path | Holds |
| --- | --- |
| `content/docs/(go-auth)/` | The go-auth pages, including the changelog |
| `content/docs/sdk/<option>/` | The SDK pages for one menu option: `nextjs`, `react`, `ssr` or `client` |
| `content/blog/` | Blog posts |
| `content/shared/` | Snippets included by more than one page |
| `../openapi/openapi.json` | The API reference pages. go-auth generates this file; the site copies it in |

Edit those to change the docs. Everything else is the site itself.

Every file under `content/docs/` is one page, and the URL follows the path:
`content/docs/sdk/react/quickstart.mdx` is `/docs/sdk/react/quickstart`. A
folder in brackets, like `(go-auth)`, is left out of the URL. Each folder's
`meta.json` sets its sidebar title, icon and page order; add a new page's
name to `pages` to place it.

The SDK options each have their own copy of a page, so a change that applies
to every framework (a renamed error code, a new option) is made in each
option's folder.

`openapi/` is copied in by `pnpm generate` on every `dev`, `build` and
`types:check`, and is gitignored.

## Development

```bash
pnpm install
pnpm dev          # http://localhost:3000
pnpm types:check  # generate, then type-check
pnpm build        # production build
pnpm start        # serve the production build
```

## Deploying

Nothing deploys on push or on a release. To publish, run the
**Website deploy** workflow from the repository's Actions tab and pick
production or preview. The **Website** workflow only checks that the site
builds.
