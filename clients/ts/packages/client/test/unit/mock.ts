import { apiError, json, mockFetch as createMockFetch, type MockReply, type RecordedRequest } from "../../src/testing.js";

export { apiError, json, type RecordedRequest };
export type Reply = MockReply;

/**
 * The public `@go-auth/client/testing` mock, as these tests use it: keyed by
 * "METHOD /path" below an optional `/api` base, and unmatched requests fail
 * the test (fetch rejects). `GET /auth/csrf-token` answers with a token
 * unless overridden.
 */
export function mockFetch(routes: Record<string, Reply | Reply[]> = {}) {
  return createMockFetch({ routes, baseUrl: "/api", unmatched: "throw" });
}

export const USER = {
  id: "u1",
  email: "ada@example.com",
  name: "Ada",
  role: "user" as const,
  isVerified: true,
  isBanned: false,
  twoFactorEnabled: false,
  orgOwnerCount: 0,
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-01T00:00:00Z",
};

export const SESSION = {
  id: "s1",
  userId: "u1",
  isRevoked: false,
  expiresAt: "2026-02-01T00:00:00Z",
  createdAt: "2026-01-01T00:00:00Z",
};

export const ME = { step: "authenticated", user: USER, session: SESSION, hasPassword: true };

export function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}
