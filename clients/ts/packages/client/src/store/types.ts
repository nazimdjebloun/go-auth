import type { Session, User } from "../generated/types.js";
import type { CurrentUser, MeResponse } from "../types.js";

/**
 * Where sign-in stands:
 * - `loading`: the session has not been loaded yet (call `store.init()`, or
 *   use a framework provider that does).
 * - `signedOut`: no session.
 * - `twoFactorRequired`: sign-in needs the emailed code (`state.twoFactor`).
 * - `verificationRequired`: the email address must be verified first
 *   (`state.verification`).
 * - `signedIn`: `state.user` is the signed-in user.
 */
export type AuthStatus = "loading" | "signedOut" | "twoFactorRequired" | "verificationRequired" | "signedIn";

export interface TwoFactorChallenge {
  readonly challengeId: string;
  readonly expiresAt: string | null;
  readonly codeSent: boolean | null;
  /** Set when the challenge came from an OAuth callback. */
  readonly provider: string | null;
}

export interface PendingVerification {
  readonly step: "verify_email" | "verify_invite_email";
  readonly email: string | null;
  /** The invitation challenge for `verify_invite_email`. */
  readonly challengeId: string | null;
  readonly provider: string | null;
  /**
   * True when an unverified session exists (`GET /auth/me` reported it).
   * Signing up or in before verification issues none, so this is `false`
   * right after `signUp.email` or `signIn.email`.
   */
  readonly hasSession: boolean;
  /**
   * Whether `pending.resend()` can email a new code: an email verification
   * whose address (or session) is known. False for an OAuth invitation, and
   * for an OAuth sign-in waiting on verification (the callback names no
   * address; the user signs in with the provider again).
   */
  readonly canResend: boolean;
}

/**
 * Something the UI should tell the user after a sign-in step ended without
 * a session. `emailVerified`: the address is verified, and the user signs in
 * again (verifying never starts a session on its own).
 */
export interface AuthNotice {
  readonly type: "emailVerified";
  /** The verified address, to prefill the sign-in form. */
  readonly email: string | null;
}

interface StateFields<U> {
  /**
   * The last failure to load the session (offline, 5xx), or `null`. A
   * network error on the first load leaves `status` at `signedOut` with this
   * set, so a UI can tell "offline" from "signed out". Cleared by the next
   * successful load or transition.
   */
  readonly error: Error | null;
  readonly user: CurrentUser<U> | null;
  readonly session: Session | null;
  readonly twoFactor: TwoFactorChallenge | null;
  readonly verification: PendingVerification | null;
  /** Set on `signedOut` right after a step that ended without a session; cleared by the next change. */
  readonly notice: AuthNotice | null;
}

type Signed<IsLoading extends boolean, IsAuthenticated extends boolean> = {
  /** True until the first session load settles. */
  readonly isLoading: IsLoading;
  /** True when `user` is signed in. */
  readonly isAuthenticated: IsAuthenticated;
};

/**
 * An immutable snapshot of the client's authentication state. Checking
 * `isAuthenticated` (or `status`) narrows the other fields:
 *
 * ```ts
 * if (state.isAuthenticated) state.user.email; // no `!` needed
 * ```
 */
export type AuthState<U = User> =
  | (StateFields<U> & Signed<true, false> & { readonly status: "loading"; readonly user: null; readonly session: null; readonly twoFactor: null; readonly verification: null; readonly notice: null })
  | (StateFields<U> & Signed<false, false> & { readonly status: "signedOut"; readonly user: null; readonly session: null; readonly twoFactor: null; readonly verification: null })
  | (StateFields<U> &
      Signed<false, false> & { readonly status: "twoFactorRequired"; readonly user: null; readonly session: null; readonly twoFactor: TwoFactorChallenge; readonly verification: null; readonly notice: null })
  | (StateFields<U> &
      Signed<false, false> & { readonly status: "verificationRequired"; readonly user: null; readonly session: null; readonly twoFactor: null; readonly verification: PendingVerification; readonly notice: null })
  | (StateFields<U> &
      Signed<false, true> & {
        readonly status: "signedIn";
        readonly user: CurrentUser<U>;
        /** The current session, when the server reported it. */
        readonly session: Session | null;
        readonly twoFactor: null;
        readonly verification: null;
        readonly notice: null;
      });

export type SignOutReason =
  /** `signOut()` in this tab. */
  | "logout"
  /** This client revoked its own session (`sessions.revoke`/`revokeMany`). */
  | "revoked"
  /** The session expired or was revoked elsewhere. */
  | "expired"
  /** The account is banned. */
  | "banned"
  /** The account was deleted. */
  | "account_deleted"
  /** The email change completed; sign in with the new address. */
  | "email_changed"
  /** Another tab signed out. */
  | "remote";

export interface AuthEvents<U = User> {
  /** A session started: a sign-in, another tab signing in, or another account replacing the signed-in one. */
  signedIn: { user: CurrentUser<U> };
  /** The session ended. Not emitted when a challenge or a sessionless verification step is abandoned. */
  signedOut: { reason: SignOutReason };
  /** The signed-in user's fields changed. */
  userChanged: { user: CurrentUser<U> };
  /**
   * The session's identity or active organization changed while signed in,
   * for example after `orgs.setActive`. Org-scoped caches should refetch.
   */
  sessionChanged: { session: Session | null; previous: Session | null };
}

/** The framework-agnostic auth state container. */
export interface AuthStore<U = User> {
  /** The current snapshot; the same object until the state changes. */
  getSnapshot(): AuthState<U>;
  /** The initial (or hydrated) snapshot, for server rendering and hydration. */
  getServerSnapshot(): AuthState<U>;
  /** Calls `listener` with the new state after every change. Returns an unsubscribe function. */
  subscribe(listener: (state: AuthState<U>) => void): () => void;
  /**
   * Loads the session once (`GET /auth/me`) and resolves with the state.
   * Later calls return the same promise. It never rejects: a failed load
   * (offline, a 5xx) resolves with `status: "signedOut"` and `error` set,
   * and the next call to `init()` tries again. A challenge or verification
   * step in progress is kept.
   */
  init(): Promise<AuthState<U>>;
  /**
   * Reloads the session from the server now. Unlike `init()`, it rejects
   * when the load fails (the error is also in `state.error`).
   */
  reload(): Promise<AuthState<U>>;
  /**
   * Reloads the session if it is worth checking: at most every 5 seconds,
   * only after the first load, and only with a session to check (or a failed
   * load to retry). Browsers call it on focus, visibility and reconnect
   * (`revalidateOnFocus`); a framework binding may call it on navigation.
   * Never rejects.
   */
  revalidate(): void;
  /**
   * Seeds the store with a session the server already loaded, so a client
   * created once (a module singleton) can still start from per-request data.
   * Applies only before the first load settles (`loading`) and returns
   * whether it did; later calls are ignored.
   *
   * Browser only: on a server, a module-level client is shared by every
   * request, so the first visitor's session would be shown to the next.
   * Outside a browser it changes nothing and returns `false`. Server code
   * creates a client per request with `initialState` instead
   * (`@go-auth/ssr`), and React passes `initialState` to `GoAuthProvider`.
   */
  hydrate(initial: InitialAuthState<U>): boolean;
}

export interface InitialAuthState<U = User> {
  user: CurrentUser<U> | null;
  session?: Session | null | undefined;
}

/**
 * The state changes endpoint methods may cause. Endpoints get this narrow
 * view instead of the store, so every side effect goes through one of these.
 */
export interface AuthEffects<U = User> {
  state(): AuthState<U>;
  /**
   * Applies a server authentication outcome (`step`). `hasPassword` fills
   * the field responses omit when the caller knows it (a password sign-in);
   * otherwise the user is reloaded from `GET /auth/me`.
   */
  applyResponse(res: { step: string }, known?: { hasPassword?: boolean; hasSession?: boolean }): Promise<void>;
  /** Applies a `GET /auth/me` response. */
  applyMe(me: MeResponse<U>): void;
  /** Starts a new `GET /auth/me` that no earlier one can overwrite. Never rejects. */
  reloadSession(): Promise<void>;
  /** Enters a two-factor challenge reported outside a JSON response (an OAuth callback URL). */
  startChallenge(challenge: TwoFactorChallenge): void;
  /** Enters a verification step reported outside a JSON response; `canResend` is derived. */
  startPending(pending: Omit<PendingVerification, "canResend">): void;
  updateChallenge(patch: Partial<TwoFactorChallenge>): void;
  patchUser(patch: Partial<CurrentUser<U>>): void;
  /** Signs out locally (the server session is already gone). */
  signOut(reason: SignOutReason): void;
  /** Leaves a two-factor or verification step; no request, no event. */
  cancelSignIn(): void;
  /**
   * An email verification finished without a session: leaves the
   * verification step for `signedOut` with an `emailVerified` notice. A
   * signed-in state is left alone.
   */
  emailVerified(email: string | null): void;
}
