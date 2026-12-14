# Changesets

Every `@go-auth/*` package shares one version (`fixed` in `config.json`): a
change to any of them bumps and publishes all of them.

- `pnpm changeset`: describe a change (pick the packages it touches and the
  bump: patch, minor or major).
- `pnpm version-packages`: apply the pending changesets, bump every package
  and write the changelogs.
- `pnpm release`: build, then publish every package to npm.

To release, run `pnpm version-packages`, commit and push to main: the
`SDK release` workflow publishes the new versions.
