/**
 * `@go-auth/client/testing`: a fake go-auth backend for your app's tests.
 * Hand its `fetch` to the client and your components talk to it instead
 * of a server:
 *
 * ```ts
 * import { createGoAuthClient } from "@go-auth/client";
 * import { mockFetch, json, signedIn, testOrganization } from "@go-auth/client/testing";
 *
 * const backend = mockFetch({
 *   baseUrl: "/api",
 *   routes: { "GET /auth/orgs": json(200, { orgs: [testOrganization()], limit: 100, offset: 0 }) },
 * });
 * const goAuth = createGoAuthClient({ baseUrl: "/api", fetch: backend.fetch, initialState: signedIn() });
 *
 * // ... render, click ...
 * expect(backend.calls().map((r) => `${r.method} ${r.path}`)).toEqual(["GET /auth/orgs"]);
 * ```
 *
 * It answers `GET /auth/csrf-token` by itself, so writes work without a
 * route for it. It needs no test framework.
 */
export * from "./mock.js";
export {
  resourceConformance,
  type ConformanceCheck,
  type MountedResource,
  type ResourceAdapter,
} from "./conformance.js";
