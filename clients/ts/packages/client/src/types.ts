import type { FeatureFlags } from "./features.js";
import type { Role, Session, User, VerificationDelivery } from "./generated/types.js";
import type { AppAccess, OrgAccess } from "./roles.js";

/** A user whose app role is the fixed `"user" | "admin"` role (app permissions off). */
export type FixedRoleUser = Omit<User, "role" | "appRoleId" | "appRoleAssignmentRevision"> & { role: Role };

/** A user whose app role is a permission role (app permissions on). */
export type PermissionRoleUser = Omit<User, "role"> & { role?: never };

/**
 * The user shape for a client's declared features: fixed roles when
 * `appPermissions` is `false`, permission roles when it is `true`, and the
 * union of both when it is not declared.
 */
export type UserFor<F extends FeatureFlags> = F["appPermissions"] extends false
  ? FixedRoleUser
  : F["appPermissions"] extends true
    ? PermissionRoleUser
    : User;

/** `GET /auth/me` for a signed-in, verified account. */
export type CurrentUser<U = User> = U & {
  /** False for accounts created through OAuth that never set a password. */
  hasPassword: boolean;
};

/** `GET /auth/me` while email verification is still required. */
export interface UnverifiedMe {
  step: "verify_email";
  /** The address waiting on verification. */
  email: string;
}

/** `GET /auth/me` for a signed-in, verified account. */
export interface VerifiedMe<U = User> {
  step: "authenticated";
  user: U;
  session: Session;
  /** False for accounts created through OAuth that never set a password. */
  hasPassword: boolean;
}

export type MeResponse<U = User> = VerifiedMe<U> | UnverifiedMe;

/** Signed in; the session cookies are set. */
export interface AuthenticatedResponse<U = User> {
  step: "authenticated";
  user?: U;
  session?: Session;
  message?: string;
  /** OAuth invitation flows only: the account was created by this sign-in. */
  isNewUser?: boolean;
}

/** A second factor is required. Submit the emailed code to `twoFactor.verify`. */
export interface TwoFactorResponse<U = User> {
  step: "two_factor";
  challengeId: string;
  expiresAt: string;
  codeSent: boolean;
  user?: U;
  message?: string;
}

/** The email address must be verified before a session is issued. */
export interface VerifyEmailResponse<U = User> {
  step: "verify_email";
  user?: U;
  /** Present when the server reports only the address (`POST /auth/refresh`). */
  email?: string;
  message?: string;
  verificationDelivery?: VerificationDelivery;
}

/** No session: sign in again (after sign-out, email change, or verification without a session). */
export interface SignInRequiredResponse<U = User> {
  step: "sign_in";
  user?: U;
  message?: string;
}

/** Any authentication outcome the server can return. */
export type AuthResponse<U = User> =
  | AuthenticatedResponse<U>
  | TwoFactorResponse<U>
  | VerifyEmailResponse<U>
  | SignInRequiredResponse<U>;

/** What `signIn.email` resolves with: signed in, or the next step. */
export type SignInResult<U = User> = AuthenticatedResponse<U> | TwoFactorResponse<U> | VerifyEmailResponse<U>;
/** What `signUp.email` resolves with. */
export type SignUpResult<U = User> = SignInResult<U>;

/** What `sessions.refresh` resolves with: still signed in, or still waiting on email verification. */
export type RefreshResponse<U = User> = AuthenticatedResponse<U> | VerifyEmailResponse<U>;

/** Permission checks over an access snapshot. */
export interface PermissionChecks<K extends string = string> {
  /** True when the role has full access or grants `key`. */
  can(key: K): boolean;
  /** True when every key is granted. */
  canAll(keys: readonly K[]): boolean;
  /** True when at least one key is granted. */
  canAny(keys: readonly K[]): boolean;
  /**
   * True when the role passes the check go-auth's route for `method` runs:
   * `access.canCall(goAuth.admin.users.ban)`. See `canCall`.
   */
  canCall(method: (...args: never[]) => Promise<unknown>): boolean;
}

/**
 * An app access response with `can()`. `K` is the app's permission keys when
 * the client was created with a generated `config`, otherwise any string.
 */
export type AppAccessSnapshot<K extends string = string> = AppAccess<K> & PermissionChecks<K>;
/** An org access response with `can()`, typed like {@link AppAccessSnapshot}. */
export type OrgAccessSnapshot<K extends string = string> = OrgAccess<K> & PermissionChecks<K>;

/**
 * The app access a client's `access.get()` returns, typed by its config:
 * `type MyAccess = AppAccessOf<typeof goAuth>`. Works for any go-auth client,
 * in the browser or on the server.
 */
export type AppAccessOf<C> = C extends { access: { get(...args: never[]): Promise<infer A> } } ? A : AppAccessSnapshot;

/**
 * The org access a client's `orgs.getAccess()` returns, typed by its config:
 * `type TeamAccess = OrgAccessOf<typeof goAuth>`.
 */
export type OrgAccessOf<C> = C extends { orgs: { getAccess(...args: never[]): Promise<infer A> } } ? A : OrgAccessSnapshot;
