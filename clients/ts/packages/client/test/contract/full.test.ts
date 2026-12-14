/**
 * The SDK against a real go-auth with every feature on (tools/testserver,
 * GOAUTH_MODE=full). Each test signs up its own users.
 */
import { beforeAll, describe, expect, test } from "vitest";
import {
  createGoAuthClient,
  GoAuthError,
  isGoAuthError,
  isRevisionMismatch,
  isSessionLost,
  type AuthEvents,
} from "../../src/index.js";
import { adminSignIn, app, email, FULL_URL, inbox, ORIGIN, PASSWORD, serverUp } from "./harness.js";

beforeAll(async () => {
  if (!(await serverUp(FULL_URL))) throw new Error(`go-auth testserver is not running at ${FULL_URL}; run \`pnpm testserver\``);
});

/** Registers, verifies and signs in a fresh account. */
async function signUp(label = "user") {
  const c = app();
  const address = email(label);
  const box = await inbox(FULL_URL, address);
  const res = await c.signUp.email({ email: address, password: PASSWORD, name: label });
  expect(res.step).toBe("verify_email");
  await c.email.verify({ code: await box.code("verification") });
  await c.signIn.email({ email: address, password: PASSWORD });
  expect(c.store.getSnapshot().status).toBe("signedIn");
  return Object.assign(c, { address });
}

describe("sign-up and sign-in", () => {
  test("register → verify email → sign in", async () => {
    const c = app();
    const address = email("signup");
    await c.store.init();
    expect(c.store.getSnapshot().status).toBe("signedOut");

    const box = await inbox(FULL_URL, address);
    const res = await c.signUp.email({ email: address, password: PASSWORD, name: "Signup" });
    expect(res.step).toBe("verify_email");
    expect(c.store.getSnapshot()).toMatchObject({ status: "verificationRequired", verification: { step: "verify_email", email: address } });

    // No session exists yet: resend falls back to the pending address.
    await c.email.resendVerification();
    const verified = await c.email.verify({ code: await box.code("verification") });
    expect(verified.step).toBe("sign_in");
    expect(c.store.getSnapshot()).toMatchObject({ status: "signedOut", verification: null });

    await c.signIn.email({ email: address, password: PASSWORD });
    const snap = c.store.getSnapshot();
    expect(snap.status).toBe("signedIn");
    expect(snap.user).toMatchObject({ email: address, name: "Signup", isVerified: true });

    const me = await c.getSession();
    expect(me).toMatchObject({ step: "authenticated", user: { email: address } });
  });

  test("signing in before verifying asks for the code again", async () => {
    const c = app();
    const address = email("pending");
    const box = await inbox(FULL_URL, address);
    await c.signUp.email({ email: address, password: PASSWORD, name: "Pending" });

    const later = app();
    const res = await later.signIn.email({ email: address, password: PASSWORD });
    expect(res.step).toBe("verify_email");
    expect(later.store.getSnapshot()).toMatchObject({ status: "verificationRequired", verification: { email: address } });
    // Without a session the resend goes by address, which never says whether
    // the account exists or whether a new code went out.
    const resent = await later.email.resendVerification();
    expect(resent.codeSent).toBeUndefined();
    await later.email.verify({ code: await box.code("verification") });
    expect((await later.signIn.email({ email: address, password: PASSWORD })).step).toBe("authenticated");
  });

  test("logout, then login with the password", async () => {
    const c = await signUp("login");
    const events: string[] = [];
    c.events.on("signedOut", (e: AuthEvents["signedOut"]) => events.push(`out:${e.reason}`));
    c.events.on("signedIn", () => events.push("in"));

    await c.signOut();
    expect(c.store.getSnapshot().status).toBe("signedOut");
    await expect(c.getSession()).rejects.toSatisfy(isSessionLost);

    const res = await c.signIn.email({ email: c.address, password: PASSWORD });
    expect(res.step).toBe("authenticated");
    expect(c.store.getSnapshot().user?.email).toBe(c.address);
    expect(events).toEqual(["out:logout", "in"]);
  });

  test("wrong password is a typed error, not a sign-out", async () => {
    const c = await signUp("wrongpw");
    const other = app();
    const err = await other.signIn.email({ email: c.address, password: "nope-nope-1" }).catch((e: unknown) => e);
    expect(isGoAuthError(err, "credentials_invalid")).toBe(true);
    expect((err as GoAuthError).status).toBe(401);
    expect(other.store.getSnapshot().status).not.toBe("signedIn");
  });

  test("the CSRF token is fetched once and rotated tokens are reused", async () => {
    const c = await signUp("csrf");
    await c.account.changeName({ name: "One" });
    await c.account.changeName({ name: "Two" });
    expect(c.store.getSnapshot().user?.name).toBe("Two");
  });
});

describe("server-side clients", () => {
  test("a new client per request writes with the browser's CSRF cookie, without a bootstrap", async () => {
    const c = await signUp("seeded");
    expect(c.browser.cookies.get("_csrf")).toBeTruthy();
    const sent: string[] = [];
    // What @go-auth/ssr does for each incoming request: a fresh client over the browser's cookies.
    const perRequest = createGoAuthClient({
      baseUrl: FULL_URL,
      cookies: c.browser.adapter,
      origin: ORIGIN,
      crossTab: false,
      onRequest: ({ method, url }) => void sent.push(`${method} ${new URL(url).pathname}`),
    });
    await perRequest.account.changeName({ name: "Seeded" });
    // changeName then reloads the user; no token request before the write.
    expect(sent).toEqual(["PUT /auth/name", "GET /auth/me"]);
    expect(perRequest.store.getSnapshot().user?.name).toBe("Seeded");
  });

  test("a CSRF cookie from before sign-in is replaced by a fresh token", async () => {
    const c = await signUp("stale-csrf");
    // The token minted for the signed-out browser is bound to it, not to the session.
    const signedOut = app();
    await signedOut.store.init();
    await signedOut.password.forgot({ email: c.address }); // bootstraps an anonymous token
    const anonymous = signedOut.browser.cookies.get("_csrf")!;
    c.browser.cookies.set("_csrf", anonymous);
    const sent: string[] = [];
    const perRequest = createGoAuthClient({
      baseUrl: FULL_URL,
      cookies: c.browser.adapter,
      origin: ORIGIN,
      crossTab: false,
      onRequest: ({ method, url }) => void sent.push(`${method} ${new URL(url).pathname}`),
    });
    await perRequest.account.changeName({ name: "Fresh" });
    expect(sent).toEqual(["PUT /auth/name", "GET /auth/csrf-token", "PUT /auth/name", "GET /auth/me"]);
    expect(perRequest.store.getSnapshot().user?.name).toBe("Fresh");
  });

  test("goAuth.fetch sends a raw body with go-auth's credentials and returns the response", async () => {
    const c = await signUp("fetch");
    const res = await c.fetch(`${FULL_URL}/auth/name`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Fetched" }),
    });
    expect(res.status).toBe(200);
    await c.store.reload();
    expect(c.store.getSnapshot().user?.name).toBe("Fetched");

    const denied = await c.fetch(`${FULL_URL}/admin/users`);
    expect(denied.ok).toBe(false);
    await expect(denied.json()).resolves.toHaveProperty("error");
  });
});

describe("two-factor", () => {
  test("enable → login asks for a code → verify", async () => {
    const c = await signUp("tfa");
    await c.twoFactor.enable({ password: PASSWORD, keepOtherSessions: true });
    await c.signOut();

    const box = await inbox(FULL_URL, c.address);
    const res = await c.signIn.email({ email: c.address, password: PASSWORD });
    expect(res.step).toBe("two_factor");
    expect(c.store.getSnapshot()).toMatchObject({ status: "twoFactorRequired" });
    expect(c.store.getSnapshot().twoFactor?.challengeId).toBeTruthy();

    await c.twoFactor.resend();
    await c.twoFactor.verify({ code: await box.code("2fa") });
    expect(c.store.getSnapshot()).toMatchObject({ status: "signedIn", twoFactor: null });
    expect(c.store.getSnapshot().user?.twoFactorEnabled).toBe(true);

    await c.twoFactor.disable({ password: PASSWORD });
    await c.getSession();
    expect(c.store.getSnapshot().user?.twoFactorEnabled).toBe(false);
  });

  test("a wrong code keeps the challenge", async () => {
    const c = await signUp("tfa-wrong");
    await c.twoFactor.enable({ password: PASSWORD, keepOtherSessions: true });
    await c.signOut();
    await c.signIn.email({ email: c.address, password: PASSWORD });
    const err = await c.twoFactor.verify({ code: "000000" }).catch((e: unknown) => e);
    expect(isGoAuthError(err)).toBe(true);
    expect(c.store.getSnapshot().status).toBe("twoFactorRequired");
  });
});

describe("sessions", () => {
  test("list, revoke others, and the revoked device signs out", async () => {
    const laptop = await signUp("sessions");
    const phone = app();
    await phone.signIn.email({ email: laptop.address, password: PASSWORD });

    const list = await laptop.sessions.list();
    expect(list.sessions.length).toBe(2);
    expect(list.total).toBe(2);
    expect(list.sessions.map((s) => s.id)).toContain(list.currentSessionId);

    const signedOut = new Promise<string>((resolve) => phone.events.on("signedOut", (e) => resolve(e.reason)));
    await laptop.sessions.revokeOthers();
    const err = await phone.sessions.list().catch((e: unknown) => e);
    expect(isSessionLost(err)).toBe(true);
    await expect(signedOut).resolves.toBe("expired");
    expect(phone.store.getSnapshot().status).toBe("signedOut");
    expect(laptop.store.getSnapshot().status).toBe("signedIn");
  });

  test("revoking the current session signs this client out", async () => {
    const c = await signUp("selfrevoke");
    const { currentSessionId } = await c.sessions.list();
    await c.sessions.revoke({ sessionId: currentSessionId! });
    expect(c.store.getSnapshot().status).toBe("signedOut");
  });

  test("refresh keeps the user signed in", async () => {
    const c = await signUp("refresh");
    const res = await c.sessions.refresh();
    expect(res).toBeTruthy();
    expect(c.store.getSnapshot().status).toBe("signedIn");
  });
});

describe("password", () => {
  test("change, then forgot → reset", async () => {
    const c = await signUp("password");
    await c.password.change({ oldPassword: PASSWORD, newPassword: "Changed-pass-2" });

    const anon = app();
    const box = await inbox(FULL_URL, c.address);
    await anon.password.forgot({ email: c.address });
    const token = await box.token("password_reset", "ResetURL");
    await anon.password.reset({ code: token, newPassword: "Reset-pass-3" });

    const res = await anon.signIn.email({ email: c.address, password: "Reset-pass-3" });
    expect(res.step).toBe("authenticated");
  });
});

describe("account", () => {
  test("changeName reloads the user, so the store holds what the server stored", async () => {
    const c = await signUp("rename");
    const changes: string[] = [];
    c.events.on("userChanged", (e) => changes.push(e.user?.name ?? ""));
    await c.account.changeName({ name: "  Renamed  " });
    // Read the server's copy with a second client, so this does not depend on
    // how go-auth normalizes names.
    const me = await app(FULL_URL, undefined, c.browser).getSession();
    if (me.step !== "authenticated") throw new Error(`unexpected step ${me.step}`);
    const stored = me.user.name;
    expect(stored.trim()).toBe("Renamed");
    expect(c.store.getSnapshot().user?.name).toBe(stored);
    expect(changes).toEqual([stored]);
  });

  test("email change needs codes from both mailboxes", async () => {
    const c = await signUp("emailchange");
    const next = email("changed");
    const current = await inbox(FULL_URL, c.address);
    const target = await inbox(FULL_URL, next);
    const req = await c.email.change.request({ newEmail: next, password: PASSWORD });
    expect(req.requestId).toBeTruthy();
    await c.email.change.confirm({
      requestId: req.requestId,
      currentEmailCode: await current.code("email_change"),
      newEmailCode: await target.code("email_change"),
    });
    const fresh = app();
    const res = await fresh.signIn.email({ email: next, password: PASSWORD });
    expect(res.step).toBe("authenticated");
  });

  test("delete with password signs out", async () => {
    const c = await signUp("delete");
    const reason = new Promise<string>((resolve) => c.events.on("signedOut", (e) => resolve(e.reason)));
    await c.account.delete({ password: PASSWORD });
    await expect(reason).resolves.toBe("account_deleted");
    const err = await app().signIn.email({ email: c.address, password: PASSWORD }).catch((e: unknown) => e);
    expect(isGoAuthError(err)).toBe(true);
  });
});

describe("app permissions", () => {
  test("access snapshot answers can()", async () => {
    const c = await signUp("access");
    expect(c.store.getSnapshot().user?.appRoleId).toBeTruthy();
    const access = await c.access.get();
    expect(access.can("reports.read")).toBe(true);
    expect(access.can("billing.manage")).toBe(false);
    expect(access.canAny(["billing.manage", "reports.read"])).toBe(true);
  });
});

describe("organizations", () => {
  test("create, invite, accept, permissions and revisions", async () => {
    const owner = await signUp("owner");
    const member = await signUp("member");

    const org = await owner.orgs.create({ name: "Acme", slug: `acme-${Date.now().toString(36)}` });
    expect(org.name).toBe("Acme");
    const listed = await owner.orgs.list();
    expect(listed.orgs.map((o) => o.id)).toContain(org.id);
    expect((await owner.orgs.count()).count).toBe(1);

    await owner.orgs.setActive({ orgId: org.id });
    expect(owner.store.getSnapshot().session?.activeOrgId).toBe(org.id);

    const box = await inbox(FULL_URL, member.address);
    const invite = await owner.orgs.invites.create({ orgId: org.id, email: member.address, role: "member" });
    expect(invite.id).toBeTruthy();
    expect((await owner.orgs.invites.list({ orgId: org.id })).invites).toHaveLength(1);
    await member.orgs.invites.accept({ code: await box.token("org_invite", "InviteURL") });

    const members = await owner.orgs.members.list({ orgId: org.id });
    expect(members.members.map((m) => m.userId ?? m.user?.id)).toHaveLength(2);

    const memberAccess = await member.orgs.getAccess({ orgId: org.id });
    expect(memberAccess.can("projects.read")).toBe(true);
    expect(memberAccess.can("projects.write")).toBe(false);
    const ownerAccess = await owner.orgs.getAccess({ orgId: org.id });
    expect(ownerAccess.can("projects.write")).toBe(true);

    const { roles } = await owner.orgs.roles.list({ orgId: org.id });
    expect(roles.length).toBeGreaterThan(0);
    const role = await owner.orgs.roles.create({
      orgId: org.id,
      slug: "viewer",
      name: "Viewer",
      permissionKeys: ["projects.read"],
    });
    const updated = await owner.orgs.roles.update({ role, name: "Read only" });
    expect(updated.name).toBe("Read only");
    const stale = await owner.orgs.roles.update({ role, name: "Stale" }).catch((e: unknown) => e);
    expect(isRevisionMismatch(stale)).toBe(true);
    await owner.orgs.roles.delete({ role: updated });

    await member.orgs.leave({ orgId: org.id });
    await owner.orgs.clearActive();
    expect(owner.store.getSnapshot().session?.activeOrgId ?? null).toBeNull();
    await owner.orgs.delete({ orgId: org.id });
    expect((await owner.orgs.list()).orgs).toEqual([]);
  });
});

describe("admin", () => {
  test("admin context is separate from the app session", async () => {
    const a = await adminSignIn(FULL_URL);

    // The same browser has no app session.
    const sameBrowser = app(FULL_URL, undefined, a.browser);
    await sameBrowser.store.init();
    expect(sameBrowser.store.getSnapshot().status).toBe("signedOut");

    const stats = await a.admin.stats.get();
    expect(stats).toBeTruthy();
    const users = await a.admin.users.list({ limit: 5 });
    expect(Array.isArray(users.users)).toBe(true);
    const logs = await a.admin.auditLogs.list({ eventType: ["login"], limit: 5 });
    expect(Array.isArray(logs.events)).toBe(true);
    const roles = await a.admin.roles.list();
    expect(roles.roles.map((r) => r.slug)).toContain("admin");
  });

  test("banning a user signs their client out", async () => {
    const a = await adminSignIn(FULL_URL);
    const victim = await signUp("banned");
    const id = victim.store.getSnapshot().user!.id;

    const reason = new Promise<string>((resolve) => victim.events.on("signedOut", (e) => resolve(e.reason)));
    await a.admin.users.ban({ userId: id });
    const err = await victim.sessions.list().catch((e: unknown) => e);
    expect(isSessionLost(err)).toBe(true);
    await expect(reason).resolves.toMatch(/banned|expired/);
    expect(victim.store.getSnapshot().status).toBe("signedOut");

    await a.admin.users.unban({ userId: id });
    const back = await app().signIn.email({ email: victim.address, password: PASSWORD });
    expect(back.step).toBe("authenticated");
  });

  test("invite signup", async () => {
    const a = await adminSignIn(FULL_URL);
    const address = email("invited");
    const box = await inbox(FULL_URL, address);
    await a.admin.invites.create({ email: address });
    const code = await box.token("invite", "InviteURL");

    const c = app();
    expect(await c.invites.lookup({ code })).toMatchObject({ email: address });
    const res = await c.invites.signUp({ code, name: "Invited", password: PASSWORD });
    expect(res.step).toBe("authenticated");
    expect(c.store.getSnapshot().user?.email).toBe(address);
  });
});

/**
 * go-auth ends the OAuth callback with a 200 page that redirects with
 * location.replace (so SameSite=Lax cookies set on it stick), or a 3xx.
 */
async function redirectTarget(res: Response): Promise<string> {
  if (res.status >= 300 && res.status < 400) return res.headers.get("Location")!;
  const match = /location\.replace\("([^"]+)"\)/.exec(await res.text());
  if (!match) throw new Error(`callback answered ${res.status} without a redirect`);
  return JSON.parse(`"${match[1]}"`) as string;
}

describe("oauth", () => {
  /** Plays the provider's consent screen: follows go-auth's callback and returns where it redirects. */
  async function consent(c: ReturnType<typeof app>, url: string, address: string) {
    const state = new URL(url).searchParams.get("state")!;
    const cb = `${FULL_URL}/auth/oauth/dev/callback?${new URLSearchParams({ code: address, state })}`;
    return redirectTarget(await c.browser.fetch(cb, { redirect: "manual" }));
  }

  test("sign in with a provider and handle the callback", async () => {
    const c = app();
    const url = await c.oauth.authorizationUrl({ provider: "dev" });
    expect(url).toContain("/__dev/oauth/authorize");
    const location = await consent(c, url, email("oauth"));
    expect(location.startsWith(`${ORIGIN}/auth/callback`)).toBe(true);

    const outcome = await c.oauth.handleCallback(location);
    expect(outcome.step).toBe("authenticated");
    expect(c.store.getSnapshot().status).toBe("signedIn");
    const { providers } = await c.oauth.connected();
    expect(providers.map((p) => p.provider)).toContain("dev");
  });

  test("link a provider to a password account, then unlink", async () => {
    const c = await signUp("linker");
    const url = await c.oauth.linkUrl({ provider: "dev" });
    const location = await consent(c, url, c.address);
    const outcome = await c.oauth.handleCallback(location);
    expect(outcome.step).toBe("linked");
    expect((await c.oauth.connected()).providers.map((p) => p.provider)).toContain("dev");
    await c.oauth.unlink({ provider: "dev" });
    expect((await c.oauth.connected()).providers).toEqual([]);
  });

  test("a denied consent comes back as a typed error", async () => {
    const c = app();
    const url = await c.oauth.authorizationUrl({ provider: "dev" });
    const state = new URL(url).searchParams.get("state")!;
    const res = await c.browser.fetch(`${FULL_URL}/auth/oauth/dev/callback?error=access_denied&state=${state}`, { redirect: "manual" });
    const location = await redirectTarget(res);
    const err = await c.oauth.handleCallback(location).catch((e: unknown) => e);
    expect(isGoAuthError(err)).toBe(true);
    expect(c.store.getSnapshot().status).not.toBe("signedIn");
  });
});
