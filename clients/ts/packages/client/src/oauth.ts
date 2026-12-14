/**
 * The OAuth helpers that send no request of their own: starting a provider
 * flow in the browser and reading go-auth's callback. The client puts them
 * on `goAuth.oauth` next to the OAuth endpoints.
 */
import { GoAuthError } from "./errors.js";
import type { VerificationDelivery } from "./generated/types.js";
import { safeRedirect } from "./helpers.js";
import type { AuthEffects } from "./store/index.js";
import type { RequestOptions } from "./transport/types.js";
import type { OAuthInviteParams, ProviderParams } from "./endpoints/signatures.js";

/** The outcome go-auth reports on `{BaseURL}/auth/callback` after an OAuth redirect. */
export type OAuthCallbackOutcome =
  | { step: "authenticated" }
  | { step: "linked" }
  | { step: "two_factor"; provider: string | null; challengeId: string; expiresAt: string | null }
  | { step: "verify_email"; provider: string | null; verificationDelivery: VerificationDelivery | null }
  | { step: "verify_invite_email"; challengeId: string }
  | { step: "error"; error: string; provider: string | null };

/** Where the browser goes once the provider flow is back (see `handleCallback`). */
export interface ReturnToParams {
  /**
   * A same-site path to come back to after the provider redirect, such as the
   * `?next=` of the sign-in page. Kept in `sessionStorage` for this tab and
   * handed back, checked with `safeRedirect`, by `handleCallback()`.
   */
  returnTo?: string | null | undefined;
}

/** What {@link OAuthApi.handleCallback} resolves with: the outcome, and the `returnTo` given when the flow started. */
export type OAuthCallbackResult = OAuthCallbackOutcome & {
  /** The safe `returnTo` passed to `start`, `link` or `startInvite`, or `null`. */
  readonly returnTo: string | null;
};

/**
 * What `goAuth.oauth` adds to the OAuth endpoints. `P` is the backend's
 * provider names when the client has a generated `config`.
 */
export interface OAuthHelpers<P extends string = string> {
  /**
   * Fetches the authorization URL and navigates the browser to it. Browser only.
   *
   * ```ts
   * await goAuth.oauth.start({ provider: "github", returnTo: searchParams.get("next") });
   * ```
   */
  start(input: ProviderParams<P> & ReturnToParams, options?: RequestOptions): Promise<void>;
  /** Fetches the link URL and navigates the browser to it. Browser only. */
  link(input: ProviderParams<P> & ReturnToParams, options?: RequestOptions): Promise<void>;
  /** Fetches the invitation URL and navigates to it. Browser only. */
  startInvite(input: OAuthInviteParams<P> & ReturnToParams, options?: RequestOptions): Promise<void>;
  /** Reads the outcome from a callback URL without changing any state. */
  parseCallback(url: string | URL): OAuthCallbackOutcome;
  /**
   * Reads the callback URL (default: the current location) and updates the
   * auth store. Rejects with a `GoAuthError` (status 0) when the provider
   * flow failed. `returnTo` is the safe path given to `start` (or `null`).
   *
   * ```ts
   * // app/auth/callback/page.tsx
   * const outcome = await goAuth.oauth.handleCallback();
   * if (outcome.step === "two_factor") router.replace("/sign-in"); // the store holds the challenge
   * else router.replace(outcome.returnTo ?? "/");
   * ```
   *
   * Calling `store.init()` around it is safe: a reload keeps the challenge
   * or verification step it set.
   */
  handleCallback(url?: string | URL): Promise<OAuthCallbackResult>;
}

/** The URL methods the helpers navigate with. */
export interface OAuthUrlMethods {
  authorizationUrl(input: ProviderParams, options?: RequestOptions): Promise<string>;
  linkUrl(input: ProviderParams, options?: RequestOptions): Promise<string>;
  inviteUrl(input: OAuthInviteParams, options?: RequestOptions): Promise<string>;
}

const RETURN_TO_KEY = "go-auth:oauth:returnTo";

function sessionStore(): Pick<Storage, "getItem" | "setItem" | "removeItem"> | undefined {
  try {
    return (globalThis as { sessionStorage?: Storage }).sessionStorage;
  } catch {
    return undefined; // storage blocked (privacy settings)
  }
}

/** Remembers `returnTo` for the callback; a flow started without one forgets an older one. */
function rememberReturnTo(returnTo: string | null | undefined): void {
  try {
    const storage = sessionStore();
    if (returnTo) storage?.setItem(RETURN_TO_KEY, returnTo);
    else storage?.removeItem(RETURN_TO_KEY);
  } catch {
    // quota or blocked storage: the callback just gets no returnTo
  }
}

function takeReturnTo(): string | null {
  try {
    const storage = sessionStore();
    const raw = storage?.getItem(RETURN_TO_KEY) ?? null;
    storage?.removeItem(RETURN_TO_KEY);
    const safe = safeRedirect(raw, "");
    return safe === "" ? null : safe;
  } catch {
    return null;
  }
}

function navigate(target: string): void {
  const location = (globalThis as { location?: { assign(url: string): void } }).location;
  if (!location || typeof location.assign !== "function") {
    throw new TypeError("@go-auth/client: OAuth navigation needs a browser; use the *Url methods on the server");
  }
  location.assign(target);
}

export function parseCallback(input: string | URL): OAuthCallbackOutcome {
  const href = typeof input === "string" ? input : input.href;
  const params = new URL(href, "http://callback.invalid").searchParams;
  const provider = params.get("provider");
  const error = params.get("error");
  if (error) return { step: "error", error, provider };
  switch (params.get("step")) {
    case "authenticated":
      return { step: "authenticated" };
    case "linked":
      return { step: "linked" };
    case "two_factor":
      return { step: "two_factor", provider, challengeId: params.get("challengeId") ?? "", expiresAt: params.get("expiresAt") };
    case "verify_email":
      return {
        step: "verify_email",
        provider,
        verificationDelivery: params.get("verificationDelivery") as VerificationDelivery | null,
      };
    case "verify_invite_email":
      return { step: "verify_invite_email", challengeId: params.get("challengeId") ?? "" };
    default:
      return { step: "error", error: "invalid_request", provider };
  }
}

/** Builds the OAuth helpers over the client's URL methods. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- the store of any user type (AuthEffects takes the user in parameters)
export function createOAuthHelpers(fx: AuthEffects<any>, urls: OAuthUrlMethods): OAuthHelpers {
  const go =
    <I extends object>(getUrl: (input: I, options?: RequestOptions) => Promise<string>) =>
    async ({ returnTo, ...input }: I & ReturnToParams, options?: RequestOptions) => {
      const target = await getUrl(input as unknown as I, options);
      rememberReturnTo(returnTo);
      navigate(target);
    };
  return {
    start: go(urls.authorizationUrl),
    link: go(urls.linkUrl),
    startInvite: go(urls.inviteUrl),
    parseCallback,
    async handleCallback(input?: string | URL): Promise<OAuthCallbackResult> {
      const href = input ?? (globalThis as { location?: { href: string } }).location?.href;
      if (href === undefined) throw new TypeError("@go-auth/client: handleCallback needs a URL outside the browser");
      const outcome = parseCallback(href);
      const returnTo = takeReturnTo();
      switch (outcome.step) {
        case "error":
          throw new GoAuthError({ code: outcome.error, status: 0, message: `OAuth sign-in failed: ${outcome.error}` });
        case "linked":
          break;
        case "two_factor":
          fx.startChallenge({ challengeId: outcome.challengeId, expiresAt: outcome.expiresAt, codeSent: null, provider: outcome.provider });
          break;
        case "verify_email":
          fx.startPending({ step: "verify_email", email: null, challengeId: null, provider: outcome.provider, hasSession: false });
          break;
        case "verify_invite_email":
          fx.startPending({ step: "verify_invite_email", email: null, challengeId: outcome.challengeId, provider: null, hasSession: false });
          break;
        case "authenticated":
          await fx.reloadSession();
          break;
      }
      return { ...outcome, returnTo };
    },
  };
}
