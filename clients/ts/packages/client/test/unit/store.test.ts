import { afterEach, describe, expect, test, vi } from "vitest";
import { createGoAuthClient, type SignOutReason } from "../../src/index.js";
import { apiError, deferred, json, ME, mockFetch, SESSION, USER } from "./mock.js";

function setup(routes: Parameters<typeof mockFetch>[0]) {
  const m = mockFetch(routes);
  const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
  const signedOut: SignOutReason[] = [];
  const signedIn = vi.fn();
  const userChanged = vi.fn();
  client.events.on("signedOut", ({ reason }) => signedOut.push(reason));
  client.events.on("signedIn", signedIn);
  client.events.on("userChanged", userChanged);
  return { m, client, signedOut, signedIn, userChanged };
}

describe("init", () => {
  test("loads the session once and keeps a stable snapshot", async () => {
    const { m, client, signedIn } = setup({ "GET /auth/me": json(200, ME) });
    expect(client.store.getSnapshot().status).toBe("loading");
    const listener = vi.fn();
    client.store.subscribe(listener);
    const pending = client.store.init();
    void pending.then(() => expect(listener).toHaveBeenLastCalledWith(client.store.getSnapshot()));
    expect(client.store.getSnapshot().status).toBe("loading");
    await Promise.all([pending, client.store.init()]);
    const snap = client.store.getSnapshot();
    expect(snap.status).toBe("signedIn");
    expect(snap.user).toMatchObject({ id: "u1", hasPassword: true });
    expect(snap.user).not.toHaveProperty("step");
    expect(snap.user).not.toHaveProperty("session");
    expect(snap.session?.id).toBe("s1");
    expect(client.store.getSnapshot()).toBe(snap); // same object until a change
    expect(Object.isFrozen(snap)).toBe(true);
    expect(m.calls()).toHaveLength(1);
    expect(listener).toHaveBeenCalled();
    expect(signedIn).toHaveBeenCalledTimes(1);
  });

  test("401 means anonymous", async () => {
    const { client, signedOut } = setup({ "GET /auth/me": apiError(401, "unauthorized") });
    await client.store.init();
    expect(client.store.getSnapshot().status).toBe("signedOut");
    expect(signedOut).toEqual([]); // nobody was signed in
  });

  test("an unverified account needs verification", async () => {
    const { client } = setup({
      "GET /auth/me": json(200, { step: "verify_email", id: "u1", email: "ada@example.com", isVerified: false }),
    });
    await client.store.init();
    const snap = client.store.getSnapshot();
    expect(snap.status).toBe("verificationRequired");
    expect(snap.verification).toMatchObject({ step: "verify_email", email: "ada@example.com" });
  });

  test("a network failure leaves loading, resolves with the error in state, and can be retried", async () => {
    let fail = true;
    const m = mockFetch({
      "GET /auth/me": () => {
        if (fail) throw new TypeError("offline");
        return json(200, ME);
      },
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    await expect(client.store.init()).resolves.toMatchObject({ status: "signedOut", error: { name: "GoAuthNetworkError" } });
    expect(client.store.getSnapshot().status).toBe("signedOut");
    // reload() is the explicit call: it still rejects.
    await expect(client.store.reload()).rejects.toMatchObject({ name: "GoAuthNetworkError" });
    fail = false;
    await client.store.init();
    expect(client.store.getSnapshot().status).toBe("signedIn");
  });

  test("initialState settles the store without a request", async () => {
    const m = mockFetch();
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch, initialState: { user: { ...USER, hasPassword: true }, session: SESSION } });
    expect(client.store.getSnapshot().status).toBe("signedIn");
    await client.store.init();
    expect(m.requests).toHaveLength(0);
    expect(client.store.getServerSnapshot()).toBe(client.store.getSnapshot());
  });

  test("initialState with no user is anonymous", () => {
    const client = createGoAuthClient({ baseUrl: "", fetch: mockFetch().fetch, initialState: { user: null } });
    expect(client.store.getSnapshot().status).toBe("signedOut");
  });
});

describe("sign-in flows", () => {
  test("login → authenticated", async () => {
    const { client, signedIn } = setup({ "POST /auth/login": json(200, { step: "authenticated", user: USER, session: SESSION }) });
    const res = await client.signIn.email({ email: "ada@example.com", password: "pw" });
    expect(res.step).toBe("authenticated");
    expect(client.store.getSnapshot()).toMatchObject({ status: "signedIn", user: { id: "u1" } });
    // A password sign-in proves the account has a password; no extra /auth/me.
    expect(signedIn).toHaveBeenCalledWith({ user: { ...USER, hasPassword: true } });
  });

  test("login → two_factor → verify", async () => {
    const { m, client, signedIn } = setup({
      "POST /auth/login": json(200, {
        step: "two_factor",
        challengeId: "c1",
        expiresAt: "2026-01-01T00:10:00Z",
        codeSent: true,
        user: USER,
      }),
      "POST /auth/2fa/resend": json(200, { step: "two_factor", challengeId: "c1", expiresAt: "2026-01-01T00:20:00Z", codeSent: true, message: "sent" }),
      "POST /auth/2fa/verify": json(200, { step: "authenticated", user: USER, session: SESSION }),
    });
    const res = await client.signIn.email({ email: "ada@example.com", password: "pw" });
    if (res.step !== "two_factor") throw new Error("expected two_factor");
    expect(res.challengeId).toBe("c1");
    expect(client.store.getSnapshot()).toMatchObject({
      status: "twoFactorRequired",
      user: null,
      twoFactor: { challengeId: "c1", codeSent: true },
    });
    await client.twoFactor.resend();
    expect(client.store.getSnapshot().twoFactor?.expiresAt).toBe("2026-01-01T00:20:00Z");
    await client.twoFactor.verify({ code: "123456" }); // challengeId comes from the store
    expect(m.calls().at(-1)?.body).toEqual({ challengeId: "c1", code: "123456" });
    expect(client.store.getSnapshot().status).toBe("signedIn");
    expect(signedIn).toHaveBeenCalledTimes(1);
  });

  test("login → verify_email → verify", async () => {
    const { client } = setup({
      "POST /auth/login": json(200, { step: "verify_email", user: { ...USER, isVerified: false } }),
      "POST /auth/verify-email": json(200, { step: "authenticated", user: USER }),
      "GET /auth/me": json(200, ME),
    });
    await client.signIn.email({ email: "ada@example.com", password: "pw" });
    expect(client.store.getSnapshot()).toMatchObject({ status: "verificationRequired", verification: { step: "verify_email", email: "ada@example.com" } });
    await client.email.verify({ code: "123456" });
    expect(client.store.getSnapshot().status).toBe("signedIn");
  });

  test("verification without a session leaves pending for sign-in", async () => {
    const { client, signedOut } = setup({
      "POST /auth/register": json(201, { step: "verify_email", user: { ...USER, isVerified: false } }),
      "POST /auth/verify-email": json(200, { step: "sign_in", user: USER }),
    });
    await client.signUp.email({ email: "ada@example.com", password: "pw", name: "Ada" });
    await client.email.verify({ code: "123456" });
    expect(client.store.getSnapshot()).toMatchObject({ status: "signedOut", notice: { type: "emailVerified", email: USER.email } });
    expect(signedOut).toEqual([]);
  });

  test("pending.verify sends the code the current step needs", async () => {
    const { client, m } = setup({
      "POST /auth/login": json(200, { step: "verify_email", user: { ...USER, isVerified: false } }),
      "POST /auth/verify-email": json(200, { step: "sign_in", user: USER }),
      "POST /auth/verify-email/resend": json(200, { message: "sent" }),
    });
    await client.signIn.email({ email: USER.email, password: "pw" });
    await client.pending.resend();
    const state = await client.pending.verify("ABCD1234");
    // Verifying an address starts no session: the sign-in form says why it is back.
    expect(state).toMatchObject({ status: "signedOut", notice: { type: "emailVerified", email: USER.email } });
    const sent = m.requests.filter((r) => r.path.startsWith("/auth/verify-email")).map((r) => [r.path, r.body]);
    expect(sent).toEqual([
      ["/auth/verify-email/resend", { email: USER.email }],
      ["/auth/verify-email", { code: "ABCD1234", email: USER.email }],
    ]);
  });

  test("pending.verify completes a two-factor step", async () => {
    const { client, m } = setup({
      "POST /auth/login": json(200, { step: "two_factor", challengeId: "c1", expiresAt: "2030-01-01T00:00:00Z", codeSent: true }),
      "POST /auth/2fa/verify": json(200, { step: "authenticated", user: USER }),
    });
    await client.signIn.email({ email: "a", password: "b" });
    const state = await client.pending.verify("123456");
    expect(state.status).toBe("signedIn");
    expect(m.requests.find((r) => r.path === "/auth/2fa/verify")?.body).toEqual({ challengeId: "c1", code: "123456" });
  });

  test("pending.verify without a step rejects before any request", async () => {
    const { client, m } = setup({});
    await expect(client.pending.verify("1")).rejects.toThrow(/needs a two-factor or verification step/);
    expect(m.requests).toHaveLength(0);
  });

  test("pending.cancel leaves a two-factor step without a request or event", async () => {
    const { client, m, signedOut } = setup({
      "POST /auth/login": json(200, { step: "two_factor", challengeId: "c1", expiresAt: "2030-01-01T00:00:00Z", codeSent: true }),
    });
    await client.signIn.email({ email: "a", password: "b" });
    const before = m.requests.length;
    client.pending.cancel();
    expect(client.store.getSnapshot()).toMatchObject({ status: "signedOut", twoFactor: null });
    expect(m.requests.length).toBe(before);
    expect(signedOut).toEqual([]);
  });

  test("resending before verification names the pending address", async () => {
    const { client, m } = setup({
      "POST /auth/register": json(201, { step: "verify_email", user: { ...USER, isVerified: false } }),
      "POST /auth/verify-email/resend": json(200, { message: "If an account exists, a verification email will be sent" }),
    });
    await client.signUp.email({ email: USER.email, password: "pw", name: "Ada" });
    await client.email.resendVerification();
    await client.email.resendVerification({ email: "other@example.com" });
    const bodies = m.requests.filter((r) => r.path === "/auth/verify-email/resend").map((r) => r.body);
    expect(bodies).toEqual([{ email: USER.email }, { email: "other@example.com" }]);
  });

  test("twoFactor.verify without a challenge rejects before any request", async () => {
    const { m, client } = setup({});
    await expect(client.twoFactor.verify({ code: "1" })).rejects.toThrow(/no two-factor challenge/);
    expect(m.requests).toHaveLength(0);
  });
});

describe("sign-out", () => {
  test("logout", async () => {
    const { client, signedOut } = setup({
      "GET /auth/me": json(200, ME),
      "POST /auth/logout": json(200, { step: "sign_in", message: "Logged out" }),
    });
    await client.store.init();
    await client.signOut();
    expect(client.store.getSnapshot()).toMatchObject({ status: "signedOut", user: null, session: null });
    expect(signedOut).toEqual(["logout"]);
  });

  test("logout of an expired session still signs out", async () => {
    const { client, signedOut } = setup({
      "GET /auth/me": [json(200, ME), apiError(401, "session_expired")],
      "POST /auth/logout": apiError(401, "session_expired"),
    });
    await client.store.init();
    await expect(client.signOut()).resolves.toMatchObject({ step: "sign_in" });
    expect(client.store.getSnapshot().status).toBe("signedOut");
    expect(signedOut[0]).toBeDefined();
  });

  test("a lost session on any request is confirmed with /auth/me, then signs out", async () => {
    const { m, client, signedOut } = setup({
      "GET /auth/me": [json(200, ME), apiError(401, "session_expired")],
      "GET /auth/sessions": apiError(401, "session_expired"),
    });
    await client.store.init();
    await expect(client.sessions.list()).rejects.toMatchObject({ code: "session_expired" });
    await vi.waitFor(() => expect(client.store.getSnapshot().status).toBe("signedOut"));
    expect(signedOut).toEqual(["expired"]);
    expect(m.calls().filter((c) => c.path === "/auth/me")).toHaveLength(2);
  });

  test("a stale 401 that the server contradicts does not sign out", async () => {
    const { client, signedOut } = setup({
      "GET /auth/me": json(200, ME),
      "GET /auth/sessions": apiError(401, "session_expired"),
    });
    await client.store.init();
    await expect(client.sessions.list()).rejects.toBeTruthy();
    await new Promise((r) => setTimeout(r, 10));
    expect(client.store.getSnapshot().status).toBe("signedIn");
    expect(signedOut).toEqual([]);
  });

  test("an initial /auth/me that loses the race to login does not undo it", async () => {
    const slowMe = deferred<Response>();
    const { client } = setup({
      "GET /auth/me": [() => slowMe.promise, json(200, ME)],
      "POST /auth/login": json(200, { step: "authenticated", user: USER, session: SESSION }),
    });
    const init = client.store.init();
    await client.signIn.email({ email: "ada@example.com", password: "pw" });
    slowMe.resolve(apiError(401, "unauthorized"));
    await init;
    await new Promise((r) => setTimeout(r, 10));
    expect(client.store.getSnapshot().status).toBe("signedIn");
  });

  test("user_banned signs out immediately", async () => {
    const { client, signedOut } = setup({
      "GET /auth/me": json(200, ME),
      "GET /auth/sessions": apiError(403, "user_banned"),
    });
    await client.store.init();
    await expect(client.sessions.list()).rejects.toBeTruthy();
    expect(client.store.getSnapshot().status).toBe("signedOut");
    expect(signedOut).toEqual(["banned"]);
  });

  test("server errors never sign out", async () => {
    const { client, signedOut } = setup({
      "GET /auth/me": json(200, ME),
      "GET /auth/sessions": apiError(500, "internal_error"),
    });
    await client.store.init();
    await expect(client.sessions.list()).rejects.toBeTruthy();
    expect(client.store.getSnapshot().status).toBe("signedIn");
    expect(signedOut).toEqual([]);
  });

  test("two_factor_required is a step-up, not a sign-out", async () => {
    const { client, signedOut } = setup({
      "GET /auth/me": json(200, ME),
      "POST /auth/email/change/request": apiError(403, "two_factor_required"),
    });
    await client.store.init();
    await expect(client.email.change.request({ newEmail: "b@example.com", password: "x" })).rejects.toMatchObject({
      code: "two_factor_required",
    });
    expect(client.store.getSnapshot().status).toBe("signedIn");
    expect(signedOut).toEqual([]);
  });

  test("account deletion and email change sign out with their reasons", async () => {
    const { client, signedOut } = setup({
      "GET /auth/me": json(200, ME),
      "DELETE /auth/account": json(200, { message: "deleted" }),
      "POST /auth/login": json(200, { step: "authenticated", user: USER }),
      "POST /auth/email/change/confirm": json(200, { step: "sign_in", message: "Email changed" }),
    });
    await client.store.init();
    await client.account.delete({ password: "pw" });
    await client.signIn.email({ email: "a", password: "b" });
    await client.email.change.confirm({ requestId: "r", currentEmailCode: "1", newEmailCode: "2" });
    expect(signedOut).toEqual(["account_deleted", "email_changed"]);
  });

  test("revoking the current session signs out", async () => {
    const { client, signedOut } = setup({
      "GET /auth/me": json(200, ME),
      "DELETE /auth/sessions/s1": json(200, { message: "Session revoked" }),
    });
    await client.store.init();
    await client.sessions.revoke({ sessionId: "s1" });
    expect(signedOut).toEqual(["revoked"]);
  });
});

describe("user updates", () => {
  test("changeName reloads the user; 2FA settings patch it", async () => {
    const { client, userChanged } = setup({
      // changeName reads the server's normalized name back.
      "GET /auth/me": [json(200, ME), json(200, { ...ME, user: { ...ME.user, name: "Ada L" } })],
      "PUT /auth/name": json(200, { message: "Name updated" }),
      "POST /auth/2fa/enable": json(200, { message: "enabled" }),
    });
    await client.store.init();
    await client.account.changeName({ name: "  Ada L  " });
    await client.twoFactor.enable({ password: "pw" });
    expect(client.store.getSnapshot().user).toMatchObject({ name: "Ada L", twoFactorEnabled: true });
    expect(userChanged).toHaveBeenCalledTimes(2);
  });

  test("setActive reloads the session", async () => {
    const { client } = setup({
      "GET /auth/me": [json(200, ME), json(200, { ...ME, session: { ...SESSION, activeOrgId: "o1" } })],
      "PUT /auth/orgs/active": json(200, { message: "Active org updated" }),
    });
    await client.store.init();
    await client.orgs.setActive({ orgId: "o1" });
    expect(client.store.getSnapshot().session?.activeOrgId).toBe("o1");
  });

  test("an identical reload does not notify subscribers", async () => {
    const { client } = setup({ "GET /auth/me": json(200, ME) });
    await client.store.init();
    const listener = vi.fn();
    client.store.subscribe(listener);
    const before = client.store.getSnapshot();
    await client.store.reload();
    expect(listener).not.toHaveBeenCalled();
    expect(client.store.getSnapshot()).toBe(before);
  });
});

describe("account switch", () => {
  test("signing in as someone else is a new sign-in, with a fresh CSRF token", async () => {
    const OTHER = { ...USER, id: "u2", email: "grace@example.com" };
    const { client, m, signedIn, userChanged } = setup({
      "GET /auth/me": json(200, ME),
      "POST /auth/login": json(200, { step: "authenticated", user: OTHER, session: { ...SESSION, id: "s2", userId: "u2" } }),
      "POST /auth/forgot-password": json(200, { message: "ok" }),
    });
    await client.store.init();
    await client.password.forgot({ email: "x@example.com" });
    await client.signIn.email({ email: OTHER.email, password: "pw" });
    expect(signedIn).toHaveBeenCalledTimes(2);
    expect(signedIn).toHaveBeenLastCalledWith({ user: { ...OTHER, hasPassword: true } });
    expect(userChanged).not.toHaveBeenCalled();
    const before = m.csrfBootstraps();
    await client.password.forgot({ email: "x@example.com" });
    expect(m.csrfBootstraps()).toBe(before + 1); // the old token was bound to the old session
  });
});

describe("verification steps", () => {
  test("canResend is false for an OAuth sign-in waiting on verification", async () => {
    const { client, m } = setup({});
    await client.oauth.handleCallback("/auth/callback?step=verify_email&provider=google");
    expect(client.store.getSnapshot().verification).toMatchObject({ step: "verify_email", canResend: false });
    await expect(client.pending.resend()).rejects.toThrow(/canResend is false/);
    expect(m.requests).toHaveLength(0);
  });

  test("canResend is true when the address or session is known", async () => {
    const { client } = setup({ "POST /auth/register": json(201, { step: "verify_email", user: { ...USER, isVerified: false } }) });
    await client.signUp.email({ email: USER.email, password: "pw", name: "Ada" });
    expect(client.store.getSnapshot().verification).toMatchObject({ canResend: true, hasSession: false });

    const other = setup({ "GET /auth/me": json(200, { step: "verify_email", id: "u1", email: USER.email, isVerified: false }) });
    await other.client.store.init();
    expect(other.client.store.getSnapshot().verification).toMatchObject({ canResend: true, hasSession: true });
  });

  test("a refresh answering verify_email keeps the session", async () => {
    const { client } = setup({ "POST /auth/refresh": json(200, { step: "verify_email", user: { ...USER, isVerified: false } }) });
    await client.sessions.refresh();
    expect(client.store.getSnapshot().verification).toMatchObject({ step: "verify_email", hasSession: true });
  });
});

describe("revalidation", () => {
  function page() {
    const win = new EventTarget();
    const doc = Object.assign(new EventTarget(), { visibilityState: "visible" as DocumentVisibilityState });
    vi.stubGlobal("window", win);
    vi.stubGlobal("document", doc);
    return { win, doc };
  }

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  test("coming back to the page notices a session ended elsewhere", async () => {
    const { win } = page();
    const m = mockFetch({ "GET /auth/me": [json(200, ME), apiError(401, "unauthorized")] });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch, crossTab: false });
    const signedOut = vi.fn();
    client.events.on("signedOut", signedOut);
    await client.store.init();
    win.dispatchEvent(new Event("focus"));
    await vi.waitFor(() => expect(client.store.getSnapshot().status).toBe("signedOut"));
    expect(signedOut).toHaveBeenCalledTimes(1);
    client.dispose();
  });

  test("at most once every few seconds, only with a session, and never hidden", async () => {
    const { win, doc } = page();
    let now = 1_000_000;
    vi.spyOn(Date, "now").mockImplementation(() => now);
    const m = mockFetch({ "GET /auth/me": json(200, ME) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch, crossTab: false });

    win.dispatchEvent(new Event("focus")); // before the first load: nothing
    expect(m.calls()).toHaveLength(0);
    await client.store.init();

    win.dispatchEvent(new Event("focus"));
    await vi.waitFor(() => expect(m.calls()).toHaveLength(2));
    win.dispatchEvent(new Event("online"));
    doc.visibilityState = "hidden";
    now += 10_000;
    doc.dispatchEvent(new Event("visibilitychange"));
    expect(m.calls()).toHaveLength(2);

    doc.visibilityState = "visible";
    doc.dispatchEvent(new Event("visibilitychange"));
    await vi.waitFor(() => expect(m.calls()).toHaveLength(3));

    client.dispose();
    now += 10_000;
    win.dispatchEvent(new Event("focus"));
    expect(m.calls()).toHaveLength(3);
  });

  test("revalidateOnFocus: false turns it off", async () => {
    const { win } = page();
    const m = mockFetch({ "GET /auth/me": json(200, ME) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch, crossTab: false, revalidateOnFocus: false });
    await client.store.init();
    win.dispatchEvent(new Event("focus"));
    expect(m.calls()).toHaveLength(1);
  });
});
