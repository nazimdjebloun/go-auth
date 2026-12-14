/* eslint-disable @typescript-eslint/no-explicit-any -- the endpoint engine types methods of every endpoint at once: `any` marks a slot any endpoint's types fill (a bivariant wildcard), never an unchecked value. */
/**
 * What go-auth's routes do in the client beyond sending a request: the only
 * hand-written endpoint code. Every endpoint comes from the OpenAPI document
 * (`generated/endpoints.ts`); an entry here, keyed by its name, adds input
 * defaults (`prepare`), a richer result (`map`), auth-state updates
 * (`effect`), a retry (`wrap`), a second route (`either`), and for every
 * write, what it changes in cached data (`changes`). The table is checked
 * against the endpoints: a typo, or a write that does not say what it
 * changes, fails to compile.
 */
import { withPermissionChecks } from "../access.js";
import { isGoAuthError, isSessionLost } from "../errors.js";
import type { AppAccess, OrgAccess, OrgRole, Role } from "../generated/types.js";
import { orgSlug } from "../helpers.js";
import type { ResourceChanges, ResourceKey } from "../resources/keys.js";
import { fillDays } from "../stats.js";
import type { AuthEffects } from "../store/index.js";
import type { AppAccessSnapshot, AuthenticatedResponse, OrgAccessSnapshot, SignInRequiredResponse } from "../types.js";
import type { Changes } from "./bind.js";
import type { Behaviors } from "./types.js";
import type { AppRoleRef, OrgRoleRef, SetOrgMemberRoleInput } from "./signatures.js";

// --- Changes ------------------------------------------------------------------

const NONE = "none" as const;
const refetch = (...keys: ResourceKey[]): ResourceChanges => ({ refetch: keys, stale: [] });

/** The organization a write names, as its key. */
const orgOf = (input: Readonly<Record<string, unknown>>): ResourceKey[] =>
  typeof input["orgId"] === "string" ? [["org", input["orgId"]]] : [];

/** Roles, permissions, the active org and anything else about one org. */
const ORG: Changes = (input) => refetch(...orgOf(input));
/** Member counts live on the org and the org list. */
const ORG_AND_LIST: Changes = (input) => refetch(["orgs"], ...orgOf(input));
const ORG_INVITES: Changes = (input) => refetch(...orgOf(input).map((org) => [...org, "invites"]));
/** The org is gone for this user: its own data is never shown again. */
const ORG_GONE: Changes = (input) => ({ refetch: [["orgs"]], stale: orgOf(input) });

/**
 * Admin pages are small and shown one at a time: an admin write reloads
 * everything they show, and your own access (your role may be the one that
 * changed).
 */
const ADMIN = refetch(["admin"], ["app"], ["access"]);
const ADMIN_SESSIONS = refetch(["admin"], ["app"], ["access"], ["sessions"]);
const ADMIN_ORGS: Changes = (input) => refetch(["admin"], ["app"], ["access"], ["orgs"], ...orgOf(input));
const SESSIONS = refetch(["sessions"]);

// --- Effects and inputs ----------------------------------------------------------

function signOutIfCurrent(fx: AuthEffects<any>, ids: readonly string[]): void {
  const current = fx.state().session?.id;
  if (current && ids.includes(current)) fx.signOut("revoked");
}

/** Leaving or deleting the active org changes the session; reload it. */
const reloadIfActive = (fx: AuthEffects<any>, _res: unknown, input: { orgId: string }) =>
  fx.state().session?.activeOrgId === input.orgId ? fx.reloadSession() : undefined;

/** Fills `challengeId` from the store's two-factor challenge when the caller left it out. */
function withChallenge<I extends { challengeId?: string | undefined }>(input: I, fx: AuthEffects<any>): I & { challengeId: string } {
  const challengeId = input.challengeId ?? fx.state().twoFactor?.challengeId;
  if (!challengeId) throw new TypeError("@go-auth/client: no two-factor challenge; pass challengeId");
  return { ...input, challengeId };
}

/** Whether a role is a permission role (an object) rather than a fixed role (a string). */
const isRoleRef = (role: unknown): role is { id: string; revision: number } => typeof role === "object" && role !== null;

/**
 * An access response with `can()` and friends. The route types a role's
 * `systemKey` as any string; go-auth only sends the system role keys.
 */
const appAccess = (res: AppAccess) => withPermissionChecks(res) as unknown as AppAccessSnapshot;
const orgAccess = (res: OrgAccess) => withPermissionChecks(res) as unknown as OrgAccessSnapshot;

/** An org role write's route fields from the role as last read. */
const fromOrgRole = <I extends { role: OrgRoleRef }>({ role, ...rest }: I) => ({
  ...rest,
  orgId: role.orgId,
  roleId: role.id,
  revision: role.revision,
});

/** An app role write's route fields from the role as last read. */
const fromAppRole = <I extends { role: AppRoleRef }>({ role, ...rest }: I) => ({ ...rest, roleId: role.id, revision: role.revision });

/** The member's `orgId` and `userId`, for the route path. */
const withMember = <I extends { member: SetOrgMemberRoleInput["member"] }>({ member, ...rest }: I) => ({
  ...rest,
  orgId: member.orgId,
  userId: member.userId,
});

/** `slug` with a random 4-character suffix, still a valid DNS label. */
function withSuffix(slug: string): string {
  const suffix = Math.random().toString(36).slice(2, 6).padEnd(4, "0");
  return `${slug.slice(0, 58).replace(/-+$/, "")}-${suffix}`;
}

/** The slug conflicts `orgs.create` answers itself by retrying with a suffix. */
const SLUG_TAKEN: ReadonlySet<string> = new Set(["org_slug_exists", "org_slug_reserved"]);

const url = (res: { url: string }) => res.url;

/** A password sign-in proves the account has a password. */
const passwordSignIn = { effect: (fx: AuthEffects<any>, res: { step: string }) => fx.applyResponse(res, { hasPassword: true }), changes: NONE };

// --- The table ---------------------------------------------------------------------

export const behavior = {
  // Sign-in, sign-up, sign-out and verification: the auth events clear every cache.
  "signIn.email": passwordSignIn,
  "admin.signIn.email": passwordSignIn,
  "signUp.email": passwordSignIn,
  signOut: {
    effect: (fx) => fx.signOut("logout"),
    // An already expired session counts as signed out.
    wrap: (send, { fx }) => async (input, options) => {
      try {
        return await send(input, options);
      } catch (err) {
        if (!isSessionLost(err)) throw err;
        fx.signOut("logout");
        return { step: "sign_in", message: "Logged out" } satisfies SignInRequiredResponse;
      }
    },
    changes: NONE,
  },
  getSession: { effect: (fx, me) => fx.applyMe(me) },

  "sessions.revoke": { effect: (fx, _res, input) => signOutIfCurrent(fx, [input.sessionId]), changes: SESSIONS },
  "sessions.revokeMany": { effect: (fx, _res, input) => signOutIfCurrent(fx, input.sessionIds), changes: SESSIONS },
  "sessions.revokeOthers": { changes: SESSIONS },
  // A refresh answers `verify_email` for a session that is still unverified.
  "sessions.refresh": { effect: (fx, res) => fx.applyResponse(res, { hasSession: true }), changes: SESSIONS },

  "twoFactor.verify": {
    prepare: withChallenge,
    effect: (fx, res) => {
      // A challenge without a provider came from a password sign-in.
      const challenge = fx.state().twoFactor;
      return fx.applyResponse(res, challenge && challenge.provider === null ? { hasPassword: true } : {});
    },
    changes: NONE,
  },
  "twoFactor.resend": {
    prepare: (input, fx) => withChallenge(input ?? {}, fx),
    effect: (fx, res) => fx.updateChallenge({ challengeId: res.challengeId, expiresAt: res.expiresAt, codeSent: res.codeSent }),
    changes: NONE,
  },
  // Turning on two-factor signs other sessions out, unless keepOtherSessions.
  "twoFactor.enable": { effect: (fx) => fx.patchUser({ twoFactorEnabled: true }), changes: SESSIONS },
  "twoFactor.disable": { effect: (fx) => fx.patchUser({ twoFactorEnabled: false }), changes: NONE },
  "twoFactor.requestChallenge": { changes: NONE },

  // The server normalizes the name; read it back instead of guessing.
  "account.changeName": { effect: (fx) => fx.reloadSession(), changes: NONE },
  "account.delete": { effect: (fx) => fx.signOut("account_deleted"), changes: NONE },
  "account.requestDeletion": { changes: NONE },
  "account.confirmDeletion": { effect: (fx) => fx.signOut("account_deleted"), changes: NONE },

  // Changing the password signs other sessions out.
  "password.change": { changes: SESSIONS },
  "password.forgot": { changes: NONE },
  "password.reset": { changes: NONE },
  "password.requestSet": { changes: NONE },
  "password.confirmSet": {
    prepare: (input, fx) => {
      const userId = input.userId ?? fx.state().user?.id;
      if (!userId) throw new TypeError("@go-auth/client: password.confirmSet needs userId when nobody is signed in");
      return { ...input, userId };
    },
    effect: (fx) => fx.patchUser({ hasPassword: true }),
    changes: NONE,
  },

  "email.verify": {
    // The response user is the verified account; reload for the session.
    // Without one, the user signs in again: say so through the store's notice.
    effect: (fx, res: AuthenticatedResponse | SignInRequiredResponse, input) => {
      if (res.step === "authenticated") return fx.reloadSession();
      const state = fx.state();
      const pending = state.status === "verificationRequired" ? state.verification.email : null;
      fx.emailVerified(res.user?.email ?? input.email ?? pending);
    },
    changes: NONE,
  },
  "email.resendVerification": {
    // Signing up or in before verification issues no session, so the
    // address from that response is the only way to name the account.
    prepare: (input, fx) => {
      const state = fx.state();
      const pending = state.status === "verificationRequired" && state.verification.step === "verify_email" ? state.verification.email : null;
      const email = input?.email ?? pending ?? undefined;
      return email === undefined ? {} : { email };
    },
    changes: NONE,
  },
  "email.change.request": { changes: NONE },
  "email.change.confirm": { effect: (fx) => fx.signOut("email_changed"), changes: NONE },
  "email.change.resend": { changes: NONE },
  "email.change.cancel": { changes: NONE },

  "invites.lookup": { changes: NONE },
  "invites.signUp": {
    prepare: (input) => ({ ...input, confirmPassword: input.confirmPassword ?? input.password }),
    effect: (fx, res) => fx.applyResponse(res, { hasPassword: true }),
    changes: NONE,
  },

  "oauth.authorizationUrl": { map: url },
  "oauth.linkUrl": { map: url, changes: NONE },
  "oauth.inviteUrl": { map: url, changes: NONE },
  // The signed-in user's own record, which the auth store reloads or patches.
  "oauth.unlink": { changes: NONE },
  "oauth.verifyInvite": {
    prepare: (input, fx) => {
      const challengeId = input.challengeId ?? fx.state().verification?.challengeId;
      if (!challengeId) throw new TypeError("@go-auth/client: no invitation challenge; pass challengeId");
      return { ...input, challengeId };
    },
    effect: (fx, res) => fx.applyResponse(res),
    changes: NONE,
  },

  "access.get": { map: appAccess },

  "orgs.create": {
    wrap: (send) => async (input, options) => {
      // An empty slug (a blank optional form field) means "pick one", like none.
      if (input.slug !== undefined && input.slug.trim() !== "") return send(input, options);
      const slug = orgSlug(input.name) || "org";
      try {
        // Its conflict is retried, not reported: no `requestError` for it.
        return await send({ ...input, slug }, options, SLUG_TAKEN);
      } catch (err) {
        if (!isGoAuthError(err) || !SLUG_TAKEN.has(err.code)) throw err;
        return send({ ...input, slug: withSuffix(slug) }, options);
      }
    },
    changes: refetch(["orgs"]),
  },
  "orgs.update": { changes: (input) => refetch(["orgs"], ...orgOf(input)) },
  "orgs.delete": { effect: reloadIfActive, changes: ORG_GONE },
  "orgs.leave": { effect: reloadIfActive, changes: ORG_GONE },
  "orgs.setActive": { effect: (fx) => fx.reloadSession(), changes: ORG },
  // The session's active organization, which the auth store reloads.
  "orgs.clearActive": { effect: (fx) => fx.reloadSession(), changes: NONE },
  "orgs.getAccess": { map: orgAccess },

  "orgs.members.remove": { changes: ORG_AND_LIST },
  "orgs.members.setRole": {
    // A fixed role (a string) and a permission role (an object) use different routes.
    either: { other: "orgs.members.setFixedRole", pick: (input) => typeof input.role === "string" },
    prepare: ({ member, role }) => {
      if (!isRoleRef(role)) throw new TypeError("@go-auth/client: orgs.members.setRole needs a role");
      return {
        orgId: member.orgId,
        userId: member.userId,
        roleId: role.id,
        expectedRoleRevision: role.revision,
        // A member who never had a permission role assigned has revision 0.
        expectedAssignmentRevision: member.orgRoleAssignmentRevision ?? 0,
      };
    },
    changes: ORG_AND_LIST,
  },
  "orgs.members.setFixedRole": { prepare: (input) => ({ ...withMember(input), role: input.role as OrgRole }), changes: ORG_AND_LIST },
  "orgs.members.getAccess": { map: orgAccess },

  "orgs.invites.create": {
    prepare: ({ role, ...rest }) =>
      isRoleRef(role) ? { ...rest, orgRoleId: role.id, expectedRoleRevision: role.revision } : { ...rest, ...(role ? { role } : {}) },
    changes: ORG_INVITES,
  },
  "orgs.invites.resend": { changes: ORG_INVITES },
  "orgs.invites.delete": { changes: ORG_INVITES },
  "orgs.invites.accept": { changes: refetch(["orgs"]) },

  "orgs.roles.create": { changes: ORG },
  "orgs.roles.update": { prepare: fromOrgRole, changes: ORG },
  "orgs.roles.setPermissions": { prepare: fromOrgRole, changes: ORG },
  "orgs.roles.delete": { prepare: fromOrgRole, changes: ORG },
  "orgs.permissions.initialize": { changes: ORG },

  "admin.users.create": {
    prepare: ({ role, ...rest }) =>
      isRoleRef(role) ? { ...rest, appRoleId: role.id, expectedRoleRevision: role.revision } : { ...rest, ...(role ? { role } : {}) },
    changes: ADMIN,
  },
  "admin.users.setRole": {
    // A fixed role (a string) and a permission role (an object) use different routes.
    either: { other: "admin.users.setFixedRole", pick: (input) => typeof input.role === "string" },
    prepare: (input) => {
      if (!("access" in input) || !isRoleRef(input.role)) throw new TypeError("@go-auth/client: admin.users.setRole needs a role and access");
      return {
        userId: input.userId,
        roleId: input.role.id,
        expectedRoleRevision: input.role.revision,
        expectedAssignmentRevision: input.access.assignmentRevision ?? 0,
      };
    },
    changes: ADMIN,
  },
  "admin.users.setFixedRole": { prepare: (input) => ({ userId: input.userId, role: input.role as Role }), changes: ADMIN },
  "admin.users.getAccess": { map: appAccess },
  "admin.users.ban": { changes: ADMIN },
  "admin.users.unban": { changes: ADMIN },
  "admin.users.delete": { changes: ADMIN },
  "admin.users.bulkBan": { changes: ADMIN },
  "admin.users.bulkUnban": { changes: ADMIN },
  "admin.users.bulkDelete": { changes: ADMIN },
  "admin.users.bulkRevokeSessions": { changes: ADMIN_SESSIONS },
  "admin.users.sessions.revoke": { changes: ADMIN_SESSIONS },
  "admin.users.sessions.revokeAll": { changes: ADMIN_SESSIONS },

  "admin.roles.create": { changes: ADMIN },
  "admin.roles.update": { prepare: fromAppRole, changes: ADMIN },
  "admin.roles.setPermissions": { prepare: fromAppRole, changes: ADMIN },
  "admin.roles.delete": { prepare: fromAppRole, changes: ADMIN },

  "admin.invites.create": { changes: ADMIN },
  "admin.invites.revoke": { changes: ADMIN },
  "admin.invites.resend": { changes: ADMIN },
  "admin.invites.delete": { changes: ADMIN },
  "admin.invites.bulkSend": { changes: ADMIN },
  "admin.invites.bulkResend": { changes: ADMIN },
  "admin.invites.bulkRevoke": { changes: ADMIN },
  "admin.invites.bulkDelete": { changes: ADMIN },

  "admin.orgs.delete": { changes: ADMIN_ORGS },
  "admin.orgs.members.add": { changes: ADMIN_ORGS },
  "admin.orgs.members.remove": { changes: ADMIN_ORGS },
  "admin.orgs.members.setRole": { changes: ADMIN_ORGS },

  "admin.stats.registrations": { map: (res, range) => ({ registrations: fillDays(res.registrations, range) }) },
  "admin.stats.logins": { map: (res, range) => ({ logins: fillDays(res.logins, range) }) },
} satisfies Behaviors;
