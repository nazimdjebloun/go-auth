/**
 * Where a client method's types differ from its route's wire types: the
 * generated endpoint tree types every method from the OpenAPI document, and
 * {@link Overrides} replaces the input, the result or the whole signature
 * of the methods that take friendlier input (a role as last read instead of
 * its id and revision), answer something richer (`can()` on an access
 * snapshot, the URL alone), or are typed by the client's user and keys.
 */
import type { FeatureFlags, IsEnabled } from "../features.js";
import type {
  AppAccessSnapshot,
  AuthenticatedResponse,
  AuthResponse,
  MeResponse,
  OrgAccessSnapshot,
  RefreshResponse,
  SignInRequiredResponse,
  SignInResult,
  SignUpResult,
  TwoFactorResponse,
} from "../types.js";
import type {
  AppLibraryPermissionDefinition,
  AppPermission,
  AppRole,
  AppUserRoleResult,
  OrgLibraryPermissionDefinition,
  OrgMemberRoleResult,
  OrgPermission,
  OrgPermissionRole,
} from "../roles.js";
import type { MessageResponse, OrgMemberView, OrgRole, Role } from "../generated/types.js";
import type { RequestOptions } from "../transport/types.js";

/** The key types of a client: its permission keys and OAuth provider names. */
export interface PermissionKeys {
  app: string;
  org: string;
  /** OAuth provider names. Optional so that hand-written `{ app, org }` keys still fit. */
  provider?: string;
}

/** The provider names of a client's keys. */
export type ProviderKey<P extends PermissionKeys> = P["provider"] extends string ? P["provider"] : string;

// --- Inputs -------------------------------------------------------------------

export interface VerifyTwoFactorParams {
  /** Defaults to the challenge in the auth store. */
  challengeId?: string | undefined;
  code: string;
}

export interface ResendTwoFactorParams {
  /** Defaults to the challenge in the auth store. */
  challengeId?: string | undefined;
}

/** What `twoFactor.resend` answers. */
export interface ResendTwoFactorResponse {
  step: "two_factor";
  challengeId: string;
  expiresAt: string;
  /** `false` when the previous code is still valid and was not resent. */
  codeSent: boolean;
  message: string;
}

export interface ConfirmSetPasswordInput {
  /** Defaults to the signed-in user; pass it when confirming from an emailed link without a session. */
  userId?: string | undefined;
  code: string;
  newPassword: string;
}

export interface InviteSignUpInput {
  code: string;
  name: string;
  password: string;
  /** Defaults to `password`. */
  confirmPassword?: string | undefined;
}

export interface ProviderParams<P extends string = string> {
  /**
   * The provider name configured on the server, such as `"google"`. With a
   * generated `config`, only the backend's registered providers type-check.
   */
  provider: P;
}

export interface OAuthInviteParams<P extends string = string> extends ProviderParams<P> {
  /** The invitation code from the email. */
  code: string;
}

export interface VerifyOAuthInviteParams {
  /** Defaults to the invitation challenge in the auth store. */
  challengeId?: string | undefined;
  code: string;
}

export interface CreateOrgInput {
  name: string;
  /**
   * A DNS label (`acme-inc`). Default: made from `name` (`orgSlug`); when
   * go-auth reports it taken or reserved, the call is retried once with a
   * short random suffix.
   */
  slug?: string | undefined;
}

/**
 * A permission role as last read (from `orgs.roles.list`, an access
 * snapshot's `role`, ...). Writes send its `revision`, so a role someone
 * changed since fails with `revision_mismatch` instead of being overwritten.
 */
export type OrgRoleRef = Pick<OrgPermissionRole, "orgId" | "id" | "revision">;

/** A member as last read (from `orgs.members.list`): who, and their role assignment's revision. */
export type OrgMemberRef = Pick<OrgMemberView, "orgId" | "userId" | "orgRoleAssignmentRevision">;

export interface CreateOrgInviteInput {
  orgId: string;
  email: string;
  /**
   * The role the invitee gets: a fixed org role (`"admin"` or `"member"`),
   * or a permission role from `orgs.roles.list` when org permission
   * management is on.
   */
  role?: Exclude<OrgRole, "owner"> | OrgRoleRef | undefined;
}

export interface SetOrgMemberRoleInput {
  /** The member from `orgs.members.list`. */
  member: OrgMemberRef;
  /**
   * A fixed org role (`"admin"`, `"member"`, ...), or a permission role from
   * `orgs.roles.list` when org permission management is on.
   */
  role: OrgRole | OrgRoleRef;
}

export interface RoleFields {
  name?: string | undefined;
  description?: string | undefined;
  isEnabled?: boolean | undefined;
}

export interface CreateRoleInput<K extends string = string> {
  slug: string;
  name: string;
  description?: string | undefined;
  permissionKeys: readonly K[];
}

/**
 * An app permission role as last read (from `admin.roles.list`). Writes send
 * its `revision`, so a role someone changed since fails with
 * `revision_mismatch` instead of being overwritten.
 */
export type AppRoleRef = Pick<AppRole, "id" | "revision">;

export interface AdminCreateUserInput {
  email: string;
  password: string;
  name: string;
  /** A fixed role (`"user"`, `"admin"`), or a permission role from `admin.roles.list` when app permissions are on. */
  role?: Role | AppRoleRef | undefined;
}

export interface SetAppUserRoleInput {
  userId: string;
  role: AppRoleRef;
  /** The user's access or role as last read (`users.getAccess`, `users.getRole`), for its `assignmentRevision`. */
  access: { assignmentRevision: number };
}

// --- Methods over two routes ---------------------------------------------------

type Options = RequestOptions;

/**
 * `orgs.members.setRole`: a fixed role goes to
 * `PATCH /auth/orgs/{orgId}/members/{userId}/role`, a permission role to
 * `PUT .../authorization/members/{userId}/role` with the role's and the
 * member's revisions. Without org permission management, fixed roles only.
 */
export type SetOrgMemberRoleMethod<F extends FeatureFlags, K extends string> =
  IsEnabled<F, "orgPermissionManagement"> extends true
    ? {
        (input: SetOrgMemberRoleInput & { role: OrgRole }, options?: Options): Promise<MessageResponse>;
        (input: SetOrgMemberRoleInput & { role: OrgRoleRef }, options?: Options): Promise<OrgMemberRoleResult<K>>;
        (input: SetOrgMemberRoleInput, options?: Options): Promise<MessageResponse | OrgMemberRoleResult<K>>;
      }
    : IsEnabled<F, "organizations"> extends true
      ? (input: SetOrgMemberRoleInput & { role: OrgRole }, options?: Options) => Promise<MessageResponse>
      : never;

/**
 * `admin.users.setRole`: a fixed role goes to `PATCH /admin/users/{userId}/role`,
 * a permission role to `PUT /admin/authorization/users/{userId}/role` with
 * the role's revision and the assignment revision from `access`. Without
 * app permission management, fixed roles only.
 */
export type SetAppUserRoleMethod<F extends FeatureFlags, K extends string> =
  IsEnabled<F, "appPermissionManagement"> extends true
    ? {
        (input: { userId: string; role: Role }, options?: Options): Promise<MessageResponse>;
        (input: SetAppUserRoleInput, options?: Options): Promise<AppUserRoleResult<K>>;
      }
    : (input: { userId: string; role: Role }, options?: Options) => Promise<MessageResponse>;

type Pages<T> = { limit: number; offset: number } & T;

/**
 * The methods whose types are not their route's wire types, by endpoint
 * name. `input` and `result` replace the generated ones; `method` replaces
 * the whole signature (`never` removes the method).
 */
export interface Overrides<U, P extends PermissionKeys, F extends FeatureFlags> {
  "signIn.email": { result: SignInResult<U> };
  "admin.signIn.email": { result: SignInResult<U> };
  "signUp.email": { result: SignUpResult<U> };
  signOut: { result: SignInRequiredResponse<U> };
  getSession: { result: MeResponse<U> };
  "sessions.refresh": { result: RefreshResponse<U> };

  "twoFactor.verify": { input: VerifyTwoFactorParams; result: AuthenticatedResponse<U> };
  "twoFactor.resend": { input: ResendTwoFactorParams | undefined; result: ResendTwoFactorResponse };

  "email.verify": { result: AuthenticatedResponse<U> | SignInRequiredResponse<U> };
  "email.change.confirm": { result: SignInRequiredResponse<U> };
  "password.confirmSet": { input: ConfirmSetPasswordInput };

  "invites.signUp": { input: InviteSignUpInput; result: AuthResponse<U> };

  "oauth.authorizationUrl": { input: ProviderParams<ProviderKey<P>>; result: string };
  "oauth.linkUrl": { input: ProviderParams<ProviderKey<P>>; result: string };
  "oauth.unlink": { input: ProviderParams<ProviderKey<P>> };
  "oauth.inviteUrl": { input: OAuthInviteParams<ProviderKey<P>>; result: string };
  "oauth.verifyInvite": { input: VerifyOAuthInviteParams; result: AuthenticatedResponse<U> | TwoFactorResponse<U> };

  "access.get": { result: AppAccessSnapshot<P["app"]> };

  "orgs.create": { input: CreateOrgInput };
  "orgs.getAccess": { result: OrgAccessSnapshot<P["org"]> };
  "orgs.members.setRole": {
    input: SetOrgMemberRoleInput;
    result: MessageResponse | OrgMemberRoleResult<P["org"]>;
    method: SetOrgMemberRoleMethod<F, P["org"]>;
  };
  "orgs.members.setFixedRole": { input: SetOrgMemberRoleInput & { role: OrgRole } };
  "orgs.members.getRole": { result: OrgMemberRoleResult<P["org"]> };
  "orgs.members.getAccess": { result: OrgAccessSnapshot<P["org"]> };
  "orgs.invites.create": { input: CreateOrgInviteInput };
  "orgs.roles.list": { result: Pages<{ roles: OrgPermissionRole<P["org"]>[] }> };
  "orgs.roles.create": { input: { orgId: string } & CreateRoleInput<P["org"]>; result: OrgPermissionRole<P["org"]> };
  "orgs.roles.update": { input: { role: OrgRoleRef } & RoleFields; result: OrgPermissionRole<P["org"]> };
  "orgs.roles.setPermissions": { input: { role: OrgRoleRef; permissionKeys: readonly P["org"][] }; result: OrgPermissionRole<P["org"]> };
  "orgs.roles.delete": { input: { role: OrgRoleRef } };
  "orgs.permissions.list": { result: Pages<{ permissions: OrgPermission<P["org"]>[] }> };
  "orgs.permissions.library": { result: { permissions: OrgLibraryPermissionDefinition[] } };

  "admin.users.create": { input: AdminCreateUserInput };
  "admin.users.setRole": {
    input: { userId: string; role: Role } | SetAppUserRoleInput;
    result: MessageResponse | AppUserRoleResult<P["app"]>;
    method: SetAppUserRoleMethod<F, P["app"]>;
  };
  "admin.users.setFixedRole": { input: { userId: string; role: Role } };
  "admin.users.getRole": { result: AppUserRoleResult<P["app"]> };
  "admin.users.getAccess": { result: AppAccessSnapshot<P["app"]> };
  "admin.roles.list": { result: Pages<{ roles: AppRole<P["app"]>[] }> };
  "admin.roles.create": { input: CreateRoleInput<P["app"]>; result: AppRole<P["app"]> };
  "admin.roles.update": { input: { role: AppRoleRef } & RoleFields; result: AppRole<P["app"]> };
  "admin.roles.setPermissions": { input: { role: AppRoleRef; permissionKeys: readonly P["app"][] }; result: AppRole<P["app"]> };
  "admin.roles.delete": { input: { role: AppRoleRef } };
  "admin.permissions.list": { result: Pages<{ permissions: AppPermission<P["app"]>[] }> };
  "admin.permissions.library": { result: { permissions: AppLibraryPermissionDefinition[] } };
}
