/**
 * `goAuth.pending`: one code form for whichever emailed-code step sign-in
 * is waiting on. It sends no request of its own; it calls the endpoint the
 * step needs.
 */
import type { User } from "./generated/types.js";
import type { AuthState } from "./store/index.js";
import type { EndpointContext } from "./endpoints/bind.js";
import type { RequestOptions } from "./transport/types.js";

/**
 * The emailed-code step a sign-in, sign-up or OAuth callback is waiting
 * on, whichever it is: the store's `twoFactorRequired` (a two-factor code)
 * or `verificationRequired` (an email verification or OAuth invitation code).
 * One code form can serve every step:
 *
 * ```tsx
 * if (auth.status === "twoFactorRequired" || auth.status === "verificationRequired") {
 *   return <CodeForm onSubmit={(code) => goAuth.pending.verify(code)} onResend={() => goAuth.pending.resend()} onBack={goAuth.pending.cancel} />;
 * }
 * ```
 */
export interface PendingStepApi<U = User> {
  /**
   * Sends the code for the current step: `twoFactor.verify`,
   * `email.verify` or `oauth.verifyInvite`. Resolves with the new auth
   * state: `signedIn`, or `signedOut` with an `emailVerified` notice when
   * verifying an address started no session (the user signs in again).
   *
   * @throws {TypeError} when no code step is in progress.
   * @throws {GoAuthError} the step's own errors, such as `two_factor_code_invalid`.
   */
  verify(code: string, options?: RequestOptions): Promise<AuthState<U>>;
  /**
   * Emails a new code for the current step. Check `canResend` on the state's
   * `verification` before offering it: an OAuth invitation code cannot be
   * resent (the user starts the invitation again), and neither can the code
   * of an OAuth sign-in waiting on verification (the callback names no
   * address; the user signs in with the provider again).
   *
   * @throws {TypeError} when no step can resend a code.
   */
  resend(options?: RequestOptions): Promise<void>;
  /**
   * Leaves the step, for a "back" or "use another account" button. Local
   * only: the store returns to `signedOut` and the abandoned challenge
   * expires on the server. No effect otherwise.
   */
  cancel(): void;
}

/** The methods {@link createPendingApi} sends codes with; a client without email or OAuth leaves them out. */
export interface PendingStepMethods {
  twoFactor: {
    verify(input: { code: string }, options?: RequestOptions): Promise<unknown>;
    resend(input?: undefined, options?: RequestOptions): Promise<unknown>;
  };
  email?: Pick<EmailApiLike, "verify" | "resendVerification"> | undefined;
  verifyInvite?: ((input: { code: string }, options?: RequestOptions) => Promise<unknown>) | undefined;
}

interface EmailApiLike {
  verify(input: { code: string; email?: string | undefined }, options?: RequestOptions): Promise<unknown>;
  resendVerification(input?: { email?: string | undefined }, options?: RequestOptions): Promise<unknown>;
}

const noStep = (what: string) => new TypeError(`@go-auth/client: pending.${what}() needs a two-factor or verification step in progress`);

export function createPendingApi<U extends User>(ctx: EndpointContext<U>, methods: PendingStepMethods): PendingStepApi<U> {
  const state = () => ctx.fx.state() as AuthState<U>;
  return {
    async verify(code, options) {
      const s = state();
      if (s.status === "twoFactorRequired") await methods.twoFactor.verify({ code }, options);
      else if (s.status === "verificationRequired" && s.verification.step === "verify_email" && methods.email) {
        await methods.email.verify({ code, email: s.verification.email ?? undefined }, options);
      } else if (s.status === "verificationRequired" && s.verification.step === "verify_invite_email" && methods.verifyInvite) {
        await methods.verifyInvite({ code }, options);
      } else throw noStep("verify");
      return state();
    },
    async resend(options) {
      const s = state();
      if (s.status === "twoFactorRequired") await methods.twoFactor.resend(undefined, options);
      else if (s.status === "verificationRequired" && s.verification.canResend && methods.email) {
        await methods.email.resendVerification(undefined, options);
      } else if (s.status === "verificationRequired") {
        throw new TypeError("@go-auth/client: this verification step cannot resend its code (verification.canResend is false)");
      } else throw noStep("resend");
    },
    cancel: () => ctx.fx.cancelSignIn(),
  };
}
