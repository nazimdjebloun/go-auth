/**
 * Cross-tab sync with Node's real BroadcastChannel and a stubbed browser
 * (`window`/`document`), so createCore opens the channel.
 */
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { createGoAuthClient, type GoAuthClient, type SignOutReason } from "../../src/index.js";
import { apiError, json, ME, mockFetch, SESSION, USER } from "./mock.js";

let run = 0;
let tabs: Array<GoAuthClient> = [];

beforeEach(() => {
  vi.stubGlobal("window", {});
  vi.stubGlobal("document", {});
  run++;
});

afterEach(() => {
  for (const tab of tabs) tab.dispose();
  tabs = [];
  vi.unstubAllGlobals();
});

/** N tabs of one browser: they share the server session. */
function browser(n: number, meDelayMs = 0) {
  const server = { signedIn: false };
  const baseUrl = `http://tabs-${run}.test`;
  const meCalls = { count: 0 };
  const mocks = Array.from({ length: n }, () =>
    mockFetch({
      "GET /auth/me": async () => {
        meCalls.count++;
        if (meDelayMs) await new Promise((r) => setTimeout(r, meDelayMs));
        return server.signedIn ? json(200, ME) : apiError(401, "unauthorized");
      },
      "POST /auth/login": () => {
        server.signedIn = true;
        return json(200, { step: "authenticated", user: USER, session: SESSION });
      },
      "POST /auth/logout": () => {
        server.signedIn = false;
        return json(200, { step: "sign_in" });
      },
      "PUT /auth/name": json(200, { message: "ok" }),
    }),
  );
  tabs = mocks.map((m) => createGoAuthClient({ baseUrl, fetch: m.fetch }));
  return { server, tabs, mocks, meCalls };
}

/** Lets BroadcastChannel deliveries and the reloads they start finish. */
async function settle() {
  for (let i = 0; i < 10; i++) await new Promise((r) => setTimeout(r, 5));
}

test.each([2, 4, 8])("one login across %i tabs costs one /auth/me per other tab", async (n) => {
  const { tabs, meCalls } = browser(n);
  await Promise.all(tabs.map((t) => t.store.init()));
  await settle();
  meCalls.count = 0;

  await tabs[0]!.signIn.email({ email: "e", password: "p" });
  await settle();
  expect(tabs.every((t) => t.store.getSnapshot().status === "signedIn")).toBe(true);
  // Before the fix every reloaded tab re-broadcast: 2^n - 1 calls.
  expect(meCalls.count).toBe(n - 1);
});

test("a remote sign-out signs other tabs out and drops their CSRF token", async () => {
  const { tabs, mocks } = browser(2);
  await tabs[0]!.signIn.email({ email: "e", password: "p" });
  await settle();
  const reasons: SignOutReason[] = [];
  tabs[1]!.events.on("signedOut", ({ reason }) => reasons.push(reason));
  await tabs[1]!.account.changeName({ name: "A" }); // bootstraps tab 1's CSRF token
  expect(mocks[1]!.csrfBootstraps()).toBe(1);

  await tabs[0]!.signOut();
  await settle();
  expect(tabs[1]!.store.getSnapshot().status).toBe("signedOut");
  expect(reasons).toEqual(["remote"]);

  await tabs[1]!.signIn.email({ email: "e", password: "p" });
  expect(mocks[1]!.csrfBootstraps()).toBe(2); // the old token was bound to the ended session
});

test("a burst of remote messages shares one reload at a time", async () => {
  const { tabs, meCalls } = browser(2, 30);
  await tabs[0]!.signIn.email({ email: "e", password: "p" });
  await settle();
  await new Promise((r) => setTimeout(r, 60));
  meCalls.count = 0;
  const sender = new BroadcastChannel(`go-auth:app:http://tabs-${run}.test`);
  for (let i = 0; i < 5; i++) sender.postMessage({ type: "userChanged" });
  await new Promise((r) => setTimeout(r, 200));
  sender.close();
  // tab 0 and tab 1 each coalesce five messages into at most two reloads.
  expect(meCalls.count).toBeLessThanOrEqual(4);
  expect(meCalls.count).toBeGreaterThanOrEqual(2);
});

test("tabs whose baseUrl differs only by a trailing slash share one channel", async () => {
  const { tabs: [first] } = browser(1);
  const other = createGoAuthClient({ baseUrl: `http://tabs-${run}.test/`, fetch: mockFetch({ "GET /auth/me": json(200, ME) }).fetch });
  tabs.push(other);
  await other.store.init();
  expect(other.store.getSnapshot().status).toBe("signedIn");
  await first!.store.init();
  await first!.signIn.email({ email: "e", password: "p" });
  await first!.signOut();
  await settle();
  expect(other.store.getSnapshot().status).toBe("signedOut");
});
