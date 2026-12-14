import { isGoAuthError, SESSION_LOST_CODES } from "../errors.js";
import { Emitter, reportListenerError } from "../events.js";
import type { Session, User } from "../generated/types.js";
import type { RequestErrorEvent } from "../transport/types.js";
import type { CurrentUser, MeResponse } from "../types.js";
import { CrossTab, type CrossTabMessage } from "./crosstab.js";
import type {
  AuthEffects,
  AuthEvents,
  AuthState,
  AuthStore,
  InitialAuthState,
  PendingVerification,
  SignOutReason,
  TwoFactorChallenge,
} from "./types.js";

export type * from "./types.js";

type Listener<U> = (state: AuthState<U>) => void;

const SIGNED_OUT = Object.freeze({
  status: "signedOut",
  isLoading: false,
  isAuthenticated: false,
  user: null,
  session: null,
  twoFactor: null,
  verification: null,
  error: null,
  notice: null,
} as const);

const LOADING = Object.freeze({ ...SIGNED_OUT, status: "loading", isLoading: true } as const);

export interface StoreOptions<U> {
  initialState?: InitialAuthState<U> | undefined;
  crossTabChannel?: string | undefined;
  /**
   * Called when the session changes behind this client's back: another tab
   * signed in or out, or a reload found another account. The CSRF token is
   * bound to the old session.
   */
  onRemoteAuthChange?: (() => void) | undefined;
}

/** The least time between two {@link AuthStoreImpl.revalidate} reloads. */
const REVALIDATE_INTERVAL_MS = 5_000;

/** The store implementation. */
export class AuthStoreImpl<U extends User = User> implements AuthStore<U>, AuthEffects<U> {
  readonly events = new Emitter<AuthEvents<U>>();
  private current: AuthState<U>;
  private initial: AuthState<U>;
  private readonly listeners = new Set<Listener<U>>();
  private initPromise: Promise<AuthState<U>> | null = null;
  /** Whether `init`, `hydrate` or an initial state started the first load. */
  private started = false;
  private reloadPromise: Promise<AuthState<U>> | null = null;
  /** Bumped on every transition; a slower reload must not overwrite a newer state. */
  private generation = 0;
  private readonly crossTab: CrossTab | undefined;
  private lastRevalidate = 0;
  private warnedServerHydrate = false;
  private readonly onRemoteAuthChange: () => void;

  constructor(
    private readonly loadMe: () => Promise<MeResponse<U>>,
    options: StoreOptions<U>,
  ) {
    this.onRemoteAuthChange = options.onRemoteAuthChange ?? (() => {});
    if (options.initialState) {
      this.current = fromInitial(options.initialState);
      this.initPromise = Promise.resolve(this.current);
      this.started = true;
    } else {
      this.current = LOADING;
    }
    this.initial = this.current;
    this.crossTab = options.crossTabChannel
      ? CrossTab.open(options.crossTabChannel, {
          signedOut: () => {
            this.onRemoteAuthChange();
            this.signOut("remote", false);
          },
          signedIn: () => this.onRemoteAuthChange(),
          // Transitions caused by another tab are never re-broadcast.
          reload: async () => {
            this.generation++;
            await this.forceReload(false).catch(() => {});
          },
        })
      : undefined;
  }

  // --- AuthStore -------------------------------------------------------------

  getSnapshot = (): AuthState<U> => this.current;
  getServerSnapshot = (): AuthState<U> => this.initial;
  state = (): AuthState<U> => this.current;

  subscribe = (listener: Listener<U>): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  init = (): Promise<AuthState<U>> => {
    if (!this.initPromise) {
      this.started = true;
      // A failed first load (offline, 500) is in state.error, and calling init
      // again retries it.
      const promise: Promise<AuthState<U>> = this.reload().catch(() => {
        if (this.initPromise === promise) this.initPromise = null;
        return this.current;
      });
      this.initPromise = promise;
    }
    return this.initPromise;
  };

  reload = (): Promise<AuthState<U>> => this.reloadPromise ?? this.forceReload(true);

  hydrate = (initial: InitialAuthState<U>): boolean => {
    if (typeof window === "undefined" || typeof document === "undefined") {
      // A server shares a module-level store between requests: never seed it with one visitor's session.
      if (!this.warnedServerHydrate) {
        this.warnedServerHydrate = true;
        console.warn(
          "@go-auth/client: store.hydrate() is ignored outside a browser, where a module-level client is shared by every request. " +
            "Pass initialState to GoAuthProvider (@go-auth/react), or create a client per request with initialState.",
        );
      }
      return false;
    }
    if (this.current.status !== "loading") return false;
    const beforeFirstLoad = !this.started;
    this.started = true;
    // set() bumps the generation, so a first load already in flight cannot overwrite this.
    this.set(fromInitial(initial));
    if (beforeFirstLoad) this.initial = this.current;
    this.initPromise = Promise.resolve(this.current);
    return true;
  };

  /**
   * Reloads the session when the page comes back (focus, visibility, the
   * network returning), at most every few seconds: a session revoked, or an
   * account banned, elsewhere is noticed, and a failed first load is retried.
   * Does nothing before the first load, or with no session to check.
   */
  revalidate = (): void => {
    if (!this.started || this.reloadPromise) return;
    const s = this.current;
    if (!hasSession(s) && !s.error) return;
    const now = Date.now();
    if (now - this.lastRevalidate < REVALIDATE_INTERVAL_MS) return;
    this.lastRevalidate = now;
    // A failed first load cleared initPromise: init() sets it again on success.
    if (!this.initPromise) {
      void this.init();
      return;
    }
    this.reload().catch(() => {
      // the failure is in state.error
    });
  };

  // --- AuthEffects -----------------------------------------------------------

  applyMe(me: MeResponse<U>, broadcast = true): void {
    if (me.step === "verify_email") {
      this.startPending({ step: "verify_email", email: me.email, challengeId: null, provider: null, hasSession: true });
      return;
    }
    this.setUser({ ...me.user, hasPassword: me.hasPassword } as CurrentUser<U>, me.session ?? null, broadcast);
  }

  async applyResponse(res: { step: string }, known: { hasPassword?: boolean; hasSession?: boolean } = {}): Promise<void> {
    const r = res as {
      step: string;
      user?: U;
      session?: Session;
      email?: string;
      challengeId?: string;
      expiresAt?: string | null;
      codeSent?: boolean;
      provider?: string | null;
    };
    switch (r.step) {
      case "authenticated": {
        const prev = this.current;
        const hasPassword =
          known.hasPassword ??
          (prev.isAuthenticated && prev.user.id === r.user?.id ? prev.user.hasPassword : undefined);
        if (r.user && hasPassword !== undefined) {
          this.setUser({ ...r.user, hasPassword } as CurrentUser<U>, r.session ?? null, true);
        } else {
          await this.reloadSession();
        }
        return;
      }
      case "two_factor":
        this.startChallenge({
          challengeId: r.challengeId ?? "",
          expiresAt: r.expiresAt ?? null,
          codeSent: r.codeSent ?? null,
          provider: r.provider ?? null,
        });
        return;
      case "verify_email":
        this.startPending({
          step: "verify_email",
          email: r.user?.email ?? r.email ?? null,
          challengeId: null,
          provider: r.provider ?? null,
          // Sign-up and sign-in issue no session before verification; a refresh does.
          hasSession: known.hasSession ?? false,
        });
        return;
      case "verify_invite_email":
        this.startPending({
          step: "verify_invite_email",
          email: null,
          challengeId: r.challengeId ?? null,
          provider: r.provider ?? null,
          hasSession: false,
        });
        return;
      case "sign_in":
        this.signOut("expired");
        return;
      default:
        return; // "linked" and unknown future steps leave the state alone
    }
  }

  async reloadSession(): Promise<void> {
    this.generation++;
    await this.forceReload(true).catch(() => {
      // fetchMe already recorded the failure in state.error
    });
  }

  startChallenge(challenge: TwoFactorChallenge): void {
    this.set({ ...SIGNED_OUT, status: "twoFactorRequired", twoFactor: challenge });
  }

  startPending(pending: Omit<PendingVerification, "canResend">): void {
    const canResend = pending.step === "verify_email" && (pending.email !== null || pending.hasSession);
    this.set({ ...SIGNED_OUT, status: "verificationRequired", verification: { ...pending, canResend } });
  }

  updateChallenge(patch: Partial<TwoFactorChallenge>): void {
    if (this.current.status !== "twoFactorRequired") return;
    this.set({ ...this.current, twoFactor: { ...this.current.twoFactor, ...patch } });
  }

  patchUser(patch: Partial<CurrentUser<U>>): void {
    if (!this.current.isAuthenticated) return;
    this.setUser({ ...this.current.user, ...patch }, this.current.session, true);
  }

  signOut(reason: SignOutReason, broadcast = true): void {
    const had = hasSession(this.current);
    this.set(SIGNED_OUT);
    if (had) {
      this.events.emit("signedOut", { reason });
      if (broadcast) this.post("signedOut");
    }
  }

  cancelSignIn(): void {
    if (this.current.status === "twoFactorRequired" || this.current.status === "verificationRequired") this.set(SIGNED_OUT);
  }

  emailVerified(email: string | null): void {
    if (this.current.isAuthenticated || this.current.status === "loading") return;
    this.set({ ...SIGNED_OUT, notice: { type: "emailVerified", email } });
  }

  // --- internals -------------------------------------------------------------

  /**
   * Called for every failed request. A session-lost code while a session
   * exists is confirmed against `GET /auth/me` before signing out, so a stale
   * 401 from a request that started before a sign-in cannot sign the user out.
   */
  handleRequestError = ({ error }: RequestErrorEvent): void => {
    if (!isGoAuthError(error) || !SESSION_LOST_CODES.has(error.code)) return;
    if (!hasSession(this.current)) return;
    if (error.code === "user_banned") {
      this.signOut("banned");
      return;
    }
    if (this.reloadPromise) return; // the in-flight reload decides
    this.reload().catch(() => {
      // reload already updated the state where it could
    });
  };

  dispose(): void {
    this.crossTab?.close();
    this.listeners.clear();
    this.events.clear();
  }

  /** Starts a new `GET /auth/me` even when one is in flight; the newest one wins. */
  private forceReload(broadcast: boolean): Promise<AuthState<U>> {
    const promise: Promise<AuthState<U>> = this.fetchMe(broadcast).finally(() => {
      if (this.reloadPromise === promise) this.reloadPromise = null;
    });
    this.reloadPromise = promise;
    return promise;
  }

  private async fetchMe(broadcast: boolean): Promise<AuthState<U>> {
    const started = this.generation;
    try {
      const me = await this.loadMe();
      if (this.generation !== started) return this.current;
      this.applyMe(me, broadcast);
    } catch (err) {
      if (this.generation !== started) return this.current;
      if (isGoAuthError(err) && (err.status === 401 || SESSION_LOST_CODES.has(err.code))) {
        this.noSession(err.code === "user_banned" ? "banned" : "expired", broadcast);
      } else {
        // Network or server failure: the session may still be valid. Keep the
        // state, record the error, and leave "loading" so the UI is not stuck.
        const error = err instanceof Error ? err : new Error(String(err));
        this.set(this.current.status === "loading" ? { ...SIGNED_OUT, error } : { ...this.current, error }, false);
        throw err;
      }
    }
    return this.current;
  }

  /**
   * `GET /auth/me` found no session. Only a state that had one signs out: a
   * two-factor challenge or a verification step right after sign-up has no
   * session by design, and a reload must not wipe it.
   */
  private noSession(reason: SignOutReason, broadcast: boolean): void {
    const s = this.current;
    if (hasSession(s)) this.signOut(reason, broadcast);
    else if (s.status === "loading") this.set(SIGNED_OUT);
    else if (s.error) this.set({ ...s, error: null }, false);
  }

  private setUser(user: CurrentUser<U>, session: Session | null, broadcast: boolean): void {
    const prev = this.current;
    const wasSignedIn = prev.isAuthenticated;
    if (wasSignedIn && !prev.error && sameJSON(prev.user, user) && sameJSON(prev.session, session)) return;
    // Another account replaced this one (a sign-in without a sign-out, or a
    // cross-tab message this tab missed): that is a new session, not an edit,
    // so `signedIn` fires and per-user caches start over.
    const switched = wasSignedIn && prev.user.id !== user.id;
    if (switched) this.onRemoteAuthChange();
    this.set({ ...SIGNED_OUT, status: "signedIn", isAuthenticated: true, user, session });
    if (!wasSignedIn || switched) {
      this.events.emit("signedIn", { user });
      if (broadcast) this.post("signedIn");
      return;
    }
    if (!sameJSON(prev.user, user)) {
      this.events.emit("userChanged", { user });
      if (broadcast) this.post("userChanged");
    }
    if (sessionKey(prev.session) !== sessionKey(session)) {
      this.events.emit("sessionChanged", { session, previous: prev.session });
      if (broadcast) this.post("sessionChanged");
    }
  }

  private set(next: AuthState<U>, transition = true): void {
    if (transition) this.generation++;
    this.current = freeze(next);
    const state = this.current;
    for (const listener of [...this.listeners]) {
      try {
        listener(state);
      } catch (err) {
        reportListenerError(err);
      }
    }
  }

  private post(type: CrossTabMessage): void {
    this.crossTab?.post(type);
  }
}

/** Whether the state is backed by a server session (so a 401 means it ended). */
function hasSession(state: AuthState<unknown>): boolean {
  return state.isAuthenticated || (state.status === "verificationRequired" && state.verification.hasSession);
}

/**
 * The auth state an {@link InitialAuthState} stands for: `signedIn` with the
 * user and session, or `signedOut`. For rendering a server-loaded session
 * without putting it in a store.
 */
export function authStateOf<U>(initial: InitialAuthState<U>): AuthState<U> {
  return fromInitial(initial);
}

function fromInitial<U>(initial: InitialAuthState<U>): AuthState<U> {
  return freeze(
    initial.user
      ? { ...SIGNED_OUT, status: "signedIn", isAuthenticated: true, user: initial.user, session: initial.session ?? null }
      : SIGNED_OUT,
  );
}

function freeze<U>(state: AuthState<U>): AuthState<U> {
  return Object.isFrozen(state) ? state : Object.freeze(state);
}

function sameJSON(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/** What identifies a session for `sessionChanged`: not its timestamps. */
function sessionKey(s: Session | null): string {
  return s ? `${s.id}|${s.activeOrgId ?? ""}|${s.activeOrgRole ?? ""}` : "";
}
