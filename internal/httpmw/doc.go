// Package httpmw holds the net/http middleware that go-auth's built-in routes
// and the Auth facade (Mount, Protect, Handle, RequireAuth, RequireCSRF,
// RateLimit, CORS and the guards) are built from. Applications read the
// authenticated request through the public middleware package, which wraps
// this package's accessors.
//
// AuthMiddleware validates the session cookie (transparently refreshing an
// expired session via the refresh cookie when possible) and places the
// authenticated user and session in the request context. RequireRole and
// RequireOrgRole layer a role check on top, reading the same context.
//
// RequireOrgMember resolves the org ID from r.PathValue("orgID") (falling
// back to the org_id query parameter), which ServeMux populates from a route
// pattern like "GET /auth/orgs/{orgID}"; Protect supplies PathValue for other
// routers. RequireActiveOrg resolves the org from the session's active org
// instead of a path segment.
package httpmw
