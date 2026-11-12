# Test fixtures

Go deliberately skips directories named `testdata` when expanding `./...`.
`permission_scope/placement.go` is an intentionally invalid program: it passes
org permissions to app configuration and app permissions to org configuration.
`TestPermissionScopePlacementIsCompileTimeError` runs the compiler on it and
requires both mistakes to fail. Do not copy this fixture into an application.
It contains no database data and does not seed permissions or roles.
