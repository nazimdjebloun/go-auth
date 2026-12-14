import { GoAuthError, GoAuthFeatureDisabledError, type GoAuthErrorCode } from "../errors.js";
import { DISABLED_CODES, disabledMessage } from "../features.js";
import type { RequestSpec } from "./types.js";

/** go-auth's error body. */
export interface ErrorEnvelope {
  error: string;
  message?: unknown;
}

/** The JSON body of a response, or throws the `GoAuthError` an error status means. */
export async function decode<T>(res: Response, spec: RequestSpec): Promise<T> {
  const text = await res.text();
  let body: unknown = undefined;
  // An empty body (204) is not a malformed one.
  let json = text === "";
  if (text !== "") {
    try {
      body = JSON.parse(text);
      json = true;
    } catch {
      json = false;
    }
  }
  if (res.ok) {
    if (!json) {
      throw new GoAuthError({
        code: "unexpected_response",
        status: res.status,
        method: spec.method,
        path: spec.path,
        message: `${spec.method} ${spec.path} returned a non-JSON response`,
      });
    }
    return body as T;
  }
  throw toError(res, spec, json ? body : undefined);
}

function envelopeOf(body: unknown): ErrorEnvelope | undefined {
  return typeof body === "object" && body !== null && typeof (body as { error?: unknown }).error === "string"
    ? (body as ErrorEnvelope)
    : undefined;
}

/** The error a failed response means: go-auth's code, a disabled feature, or an unexpected answer. */
export function toError(res: Response, spec: Pick<RequestSpec, "method" | "path" | "feature">, body: unknown): GoAuthError {
  const retryAfter = parseRetryAfter(res.headers.get("Retry-After"));
  const base = { status: res.status, retryAfter, method: spec.method, path: spec.path };
  const envelope = envelopeOf(body);

  let code: GoAuthErrorCode;
  let message: string;
  if (envelope) {
    code = envelope.error;
    message = typeof envelope.message === "string" && envelope.message ? envelope.message : envelope.error;
  } else if (res.status === 404) {
    code = "route_not_found"; // ServeMux's plain-text 404 without auth.JSONErrors
    message = "Route not found";
  } else if (res.status === 405) {
    code = "method_not_allowed";
    message = "Method not allowed";
  } else {
    code = "unexpected_response";
    message = `${spec.method} ${spec.path} failed with HTTP ${res.status}`;
  }

  const disabled = DISABLED_CODES[code];
  if (disabled) {
    return new GoAuthFeatureDisabledError({
      ...base,
      code,
      feature: disabled,
      message: sentences(message, disabledMessage(disabled, "server")),
    });
  }
  // Disabled features are not mounted, so their routes answer 404/405.
  if (spec.feature && (code === "route_not_found" || code === "method_not_allowed")) {
    return new GoAuthFeatureDisabledError({
      ...base,
      code,
      feature: spec.feature,
      message: sentences(
        `${spec.method} ${spec.path} is not mounted`,
        disabledMessage(spec.feature, "server"),
        "If the feature is on, check baseUrl and that client and server versions match.",
      ),
    });
  }
  return new GoAuthError({ ...base, code, message });
}

/** go-auth's error body, read from a clone; `undefined` for anything else. */
export async function peekEnvelope(res: Response): Promise<ErrorEnvelope | undefined> {
  try {
    return envelopeOf(await res.clone().json());
  } catch {
    return undefined; // not JSON
  }
}

/** Joins message fragments into sentences without doubling the final period. */
function sentences(...parts: string[]): string {
  return parts.map((p) => p.trim().replace(/[.!?]?$/, (end) => end || ".")).join(" ");
}

function parseRetryAfter(value: string | null): number | undefined {
  if (!value) return undefined;
  const seconds = Number(value);
  if (Number.isFinite(seconds)) return Math.max(0, Math.ceil(seconds));
  const date = Date.parse(value);
  if (Number.isNaN(date)) return undefined;
  return Math.max(0, Math.ceil((date - Date.now()) / 1000));
}
