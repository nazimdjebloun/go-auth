import type { DisabledFeature } from "./features.js";
import type { KnownErrorCode } from "./generated/error-codes.js";

/**
 * Codes the SDK produces itself: `unexpected_response` when a response is not
 * a go-auth error envelope (for example an HTML error page from a proxy), and
 * `feature_disabled` when this client's `features` turned a feature off.
 */
export type ClientErrorCode = "unexpected_response" | "feature_disabled";

/**
 * Every error code a {@link GoAuthError} can carry. The open `string` branch
 * keeps an older SDK compiling against a newer server that adds codes.
 */
export type GoAuthErrorCode = KnownErrorCode | ClientErrorCode | (string & {});

const BRAND = Symbol.for("@go-auth/client.error");
const NETWORK_BRAND = Symbol.for("@go-auth/client.network-error");

export interface GoAuthErrorInit {
  code: GoAuthErrorCode;
  message: string;
  status: number;
  retryAfter?: number | undefined;
  method?: string | undefined;
  path?: string | undefined;
}

/** A non-2xx response from the go-auth server. */
export class GoAuthError extends Error {
  override name = "GoAuthError";
  /** The server's `error` code, such as `"credentials_invalid"`. */
  readonly code: GoAuthErrorCode;
  /** HTTP status of the response. */
  readonly status: number;
  /**
   * Seconds to wait before retrying, from the `Retry-After` header. Set on
   * `rate_limit_exceeded` (429) and some 503s; the SDK never retries by itself.
   */
  readonly retryAfter: number | undefined;
  /** The request's method, such as `"POST"`; `undefined` for errors raised locally. */
  readonly method: string | undefined;
  /** The request's path below `baseUrl`, such as `"/auth/login"`; `undefined` for errors raised locally. */
  readonly path: string | undefined;

  constructor(init: GoAuthErrorInit) {
    super(init.message);
    this.code = init.code;
    this.status = init.status;
    this.retryAfter = init.retryAfter;
    this.method = init.method;
    this.path = init.path;
    Object.defineProperty(this, BRAND, { value: true });
  }
}

/**
 * The server has the feature behind this call turned off. go-auth answers
 * either `503 *_disabled` or, because disabled routes are not mounted,
 * `404 route_not_found` / `405 method_not_allowed`; both become this error.
 */
export class GoAuthFeatureDisabledError extends GoAuthError {
  override name = "GoAuthFeatureDisabledError";
  /** The capability that is turned off. */
  readonly feature: DisabledFeature;

  constructor(init: GoAuthErrorInit & { feature: DisabledFeature }) {
    super(init);
    this.feature = init.feature;
  }
}

/**
 * The request never produced a response: offline, DNS, CORS or TLS failure,
 * or no answer within the client's `timeout` (`timedOut`).
 */
export class GoAuthNetworkError extends Error {
  override name = "GoAuthNetworkError";
  /** True when the server was reached too slowly rather than not at all: it may still be starting. */
  readonly timedOut: boolean;

  constructor(message: string, options?: { cause?: unknown; timedOut?: boolean }) {
    super(message, options);
    this.timedOut = options?.timedOut ?? false;
    Object.defineProperty(this, NETWORK_BRAND, { value: true });
  }
}

function branded(err: unknown, brand: symbol): boolean {
  return typeof err === "object" && err !== null && (err as Record<symbol, unknown>)[brand] === true;
}

/**
 * Narrows an unknown error to a {@link GoAuthError}, optionally with a
 * specific code. Works across duplicated copies of the package.
 *
 * A request that never got a response (offline, DNS, CORS) rejects with a
 * {@link GoAuthNetworkError} instead, which is not a `GoAuthError`; check it
 * with {@link isNetworkError}. An aborted request rejects with the signal's
 * reason, unchanged.
 */
export function isGoAuthError(err: unknown): err is GoAuthError;
export function isGoAuthError<C extends GoAuthErrorCode>(err: unknown, code: C): err is GoAuthError & { readonly code: C };
export function isGoAuthError(err: unknown, code?: GoAuthErrorCode): boolean {
  return branded(err, BRAND) && (code === undefined || (err as GoAuthError).code === code);
}

/** True for a feature the server (or this client's `features`) has turned off. */
export function isFeatureDisabled(err: unknown, feature?: DisabledFeature): err is GoAuthFeatureDisabledError {
  return (
    isGoAuthError(err) &&
    typeof (err as Partial<GoAuthFeatureDisabledError>).feature === "string" &&
    (feature === undefined || (err as GoAuthFeatureDisabledError).feature === feature)
  );
}

/** True when the request failed before any response arrived. */
export function isNetworkError(err: unknown): err is GoAuthNetworkError {
  return branded(err, NETWORK_BRAND);
}

/**
 * Codes that mean the current session is gone. The client's auth store signs
 * out when a request fails with one of these.
 */
export const SESSION_LOST_CODES: ReadonlySet<string> = new Set([
  "unauthorized",
  "session_expired",
  "session_revoked",
  "session_lifetime_exceeded",
  "refresh_token_required",
  "refresh_token_invalid",
  "refresh_token_expired",
  "user_banned",
]);

/** True when the session ended (expired, revoked, or the account was banned). */
export function isSessionLost(err: unknown): err is GoAuthError {
  return isGoAuthError(err) && SESSION_LOST_CODES.has(err.code);
}

/**
 * The session is valid but this operation needs a fresh sign-in that
 * completes two-factor authentication.
 */
export function isReauthenticationRequired(err: unknown): err is GoAuthError {
  return isGoAuthError(err, "two_factor_required");
}

/** Rate limited (429), or the rate-limit store is unavailable (503). */
export function isRateLimited(err: unknown): err is GoAuthError {
  return isGoAuthError(err) && (err.code === "rate_limit_exceeded" || err.code === "rate_limit_unavailable");
}

/** A revisioned write sent a stale `revision`; reload and retry. */
export function isRevisionMismatch(err: unknown): err is GoAuthError {
  return isGoAuthError(err, "revision_mismatch");
}

/** Permissions are enabled but not initialized yet. */
export function isNotInitialized(err: unknown): err is GoAuthError {
  return (
    isGoAuthError(err) &&
    (err.code === "app_permissions_not_initialized" || err.code === "org_permissions_not_initialized")
  );
}

/**
 * Message overrides for {@link errorMessage}, by error code. `network` covers
 * a request that got no response, `timeout` one that got none in time
 * (`network` when unset); a function receives the error.
 */
export type ErrorMessages = {
  readonly [C in GoAuthErrorCode | "network" | "timeout"]?: string | ((err: GoAuthError) => string);
};

/**
 * A sentence for a toast or an inline error, for any error a go-auth call
 * (or `request()`) rejects with:
 *
 * ```ts
 * try { await goAuth.orgs.members.remove({ orgId, userId }) }
 * catch (err) { toast.error(errorMessage(err)) }
 *
 * errorMessage(err, { credentials_invalid: "Wrong email or password." });
 * ```
 *
 * Server errors use the server's message. The SDK words the cases a server
 * message does not cover: no response, rate limits (with `retryAfter`), a
 * disabled feature, a lost session, and a stale revision. Other values give
 * their `message`, or their text.
 */
export function errorMessage(err: unknown, messages?: ErrorMessages): string {
  if (isNetworkError(err)) {
    const timedOut = (err as { timedOut?: unknown }).timedOut === true;
    const custom = timedOut ? (messages?.timeout ?? messages?.network) : messages?.network;
    if (typeof custom === "string") return custom;
    return timedOut ? "The server is taking too long to answer. Try again in a moment." : "Can't reach the server. Check your connection and try again.";
  }
  if (isGoAuthError(err)) {
    // The checks below are type guards on the same type; keep the original for the fallback.
    const base: GoAuthError = err;
    const custom = messages?.[err.code];
    if (typeof custom === "string") return custom;
    if (typeof custom === "function") return custom(err);
    if (isFeatureDisabled(err)) return "This feature is turned off on the server.";
    if (isRateLimited(err)) {
      return err.retryAfter ? `Too many attempts. Try again in ${err.retryAfter} seconds.` : "Too many attempts. Try again shortly.";
    }
    if (isSessionLost(err)) return "Your session ended. Sign in again.";
    if (isRevisionMismatch(err)) return "Someone else changed this in the meantime. Reload and try again.";
    return base.message || base.code;
  }
  if (err instanceof Error) return err.message;
  return typeof err === "string" ? err : "Something went wrong.";
}
