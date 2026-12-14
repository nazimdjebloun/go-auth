/**
 * @go-auth/ssr against a real go-auth (tools/testserver, full mode): the
 * cookies a browser holds go through the helpers the way a JS server would
 * pass them. Start the server with `pnpm testserver`.
 */
import { beforeAll, describe, expect, test } from "vitest";
import { adminSignIn, app, email, FULL_URL, inbox, ORIGIN, PASSWORD, serverUp } from "../../../client/test/contract/harness.js";
import {
  createReadOnlyAdminClient,
  createReadOnlyClient,
  createServerClient,
  getAdminSession,
  getSession,
  goAuthQueries,
  prefetch,
  refreshAdminSession,
  refreshSession,
  type FetchLike,
} from "../../src/index.js";
import { prefetchedValue } from "@go-auth/client/resources";

beforeAll(async () => {
  if (!(await serverUp(FULL_URL))) throw new Error(`go-auth testserver is not running at ${FULL_URL}; run \`pnpm testserver\``);
});

/** A signed-in browser: its cookie jar holds the session and refresh cookies. */
async function signedInBrowser() {
  const c = app();
  const address = email("ssr");
  const box = await inbox(FULL_URL, address);
  await c.signUp.email({ email: address, password: PASSWORD, name: "SSR" });
  await c.email.verify({ code: await box.code("verification") });
  await c.signIn.email({ email: address, password: PASSWORD });
  return { browser: c.browser, address };
}

/** The request a browser would send to the JS server. */
function requestFrom(cookies: Map<string, string>) {
  const cookie = [...cookies].map(([k, v]) => `${k}=${v}`).join("; ");
  return new Request(`${ORIGIN}/dashboard`, { headers: cookie ? { cookie } : {} });
}

/** Applies a response's Set-Cookie headers to the browser's jar. */
function deliver(cookies: Map<string, string>, headers: Headers) {
  for (const line of headers.getSetCookie()) {
    const [pair = ""] = line.split(";");
    const eq = pair.indexOf("=");
    const name = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1).trim();
    if (value === "" || /max-age=0/i.test(line)) cookies.delete(name);
    else cookies.set(name, value);
  }
}

describe("getSession", () => {
  test("reads the signed-in user from the browser's cookies", async () => {
    const { browser, address } = await signedInBrowser();
    const result = await getSession(requestFrom(browser.cookies), { baseUrl: FULL_URL });
    expect(result.status).toBe("signedIn");
    expect(result.user).toMatchObject({ email: address, isVerified: true });
  });

  test("with only the refresh cookie it reports refreshRequired and rotates nothing", async () => {
    const { browser } = await signedInBrowser();
    browser.cookies.delete("goauth_session");
    const refreshBefore = browser.cookies.get("goauth_refresh");
    expect(refreshBefore).toBeTruthy();
    expect((await getSession(requestFrom(browser.cookies), { baseUrl: FULL_URL })).status).toBe("refreshRequired");

    // The browser's refresh token is still the current one: code that can
    // write cookies refreshes the session with it and delivers the new pair.
    const headers = new Headers();
    const goAuth = createServerClient(requestFrom(browser.cookies), { baseUrl: FULL_URL, setCookie: headers });
    expect((await goAuth.getSession()).step).toBe("authenticated");
    deliver(browser.cookies, headers);
    expect(browser.cookies.get("goauth_session")).toBeTruthy();
    expect(browser.cookies.get("goauth_refresh")).not.toBe(refreshBefore);
    expect((await getSession(requestFrom(browser.cookies), { baseUrl: FULL_URL })).status).toBe("signedIn");
  });

  test("a visitor without cookies is signed out", async () => {
    expect((await getSession(requestFrom(new Map()), { baseUrl: FULL_URL })).status).toBe("signedOut");
  });
});

describe("createServerClient", () => {
  test("signs in from the server and relays the session cookies to the browser", async () => {
    const { address } = await signedInBrowser();
    const cookies = new Map<string, string>();
    const headers = new Headers();
    const goAuth = createServerClient(requestFrom(cookies), { baseUrl: FULL_URL, setCookie: headers });
    expect((await goAuth.signIn.email({ email: address, password: PASSWORD })).step).toBe("authenticated");
    deliver(cookies, headers);
    expect((await getSession(requestFrom(cookies), { baseUrl: FULL_URL })).user).toMatchObject({ email: address });
  });

  test("writes pass go-auth's Origin and CSRF checks", async () => {
    const { browser } = await signedInBrowser();
    const headers = new Headers();
    const goAuth = createServerClient(requestFrom(browser.cookies), { baseUrl: FULL_URL, setCookie: headers });
    await goAuth.account.changeName({ name: "Renamed on the server" });
    deliver(browser.cookies, headers);
    expect((await getSession(requestFrom(browser.cookies), { baseUrl: FULL_URL })).user).toMatchObject({ name: "Renamed on the server" });
  });
});

describe("createReadOnlyClient", () => {
  test("a page reads the visitor's org and permissions without touching the refresh token", async () => {
    const c = app();
    const address = email("ssr-ro");
    const box = await inbox(FULL_URL, address);
    await c.signUp.email({ email: address, password: PASSWORD, name: "RO" });
    await c.email.verify({ code: await box.code("verification") });
    await c.signIn.email({ email: address, password: PASSWORD });
    const org = await c.orgs.create({ name: "SSR read", slug: `ssr-ro-${Date.now()}` });
    const refreshBefore = c.browser.cookies.get("goauth_refresh");

    const goAuth = createReadOnlyClient(requestFrom(c.browser.cookies), { baseUrl: FULL_URL });
    const { orgs } = await goAuth.orgs.list();
    expect(orgs.map((o) => o.id)).toContain(org.id);
    const access = await goAuth.orgs.getAccess({ orgId: org.id });
    expect(access.isFullAccess || access.permissionKeys.length > 0).toBe(true);
    await expect(goAuth.orgs.create({ name: "Nope", slug: `nope-${Date.now()}` })).rejects.toThrow(/cannot send POST/);
    expect(c.browser.cookies.get("goauth_refresh")).toBe(refreshBefore);
  });

  test("with dedupe, a render's repeated reads reach go-auth once; prefetch hands plain data over", async () => {
    const c = app();
    const address = email("ssr-dd");
    const box = await inbox(FULL_URL, address);
    await c.signUp.email({ email: address, password: PASSWORD, name: "DD" });
    await c.email.verify({ code: await box.code("verification") });
    await c.signIn.email({ email: address, password: PASSWORD });
    const org = await c.orgs.create({ name: "Dedupe", slug: `ssr-dd-${Date.now()}` });

    const sent: string[] = [];
    const counting: FetchLike = (input, init) => {
      sent.push(`${init.method ?? "GET"} ${new URL(input).pathname}`);
      return fetch(input, init);
    };
    const goAuth = createReadOnlyClient(requestFrom(c.browser.cookies), { baseUrl: FULL_URL, fetch: counting, dedupe: true });
    // The layout and the page both list the teams, the page also reads access.
    const [layout, page] = await Promise.all([goAuth.orgs.list({ limit: 100 }), goAuth.orgs.list({ limit: 100 })]);
    expect(page).toEqual(layout);
    const data = await prefetch(goAuth, [goAuthQueries.orgs(), goAuthQueries.orgAccess(org.id)]);
    // orgs() is orgs.list({ limit: 100 }): already sent.
    expect(sent.filter((r) => r === "GET /auth/orgs")).toHaveLength(1);
    expect(sent.filter((r) => r === `GET /auth/orgs/${org.id}/access`)).toHaveLength(1);

    const handed = JSON.parse(JSON.stringify(data)) as typeof data;
    expect(handed.map((entry) => entry.key)).toEqual([goAuthQueries.orgs().list.key, goAuthQueries.orgs().count.key, ["org", org.id, "access"]]);
    expect((handed[0]!.data as { id: string }[]).map((o) => o.id)).toContain(org.id);
    const access = prefetchedValue(handed[2]!) as { can(key: string): boolean; isFullAccess: boolean };
    expect(access.isFullAccess).toBe(true); // the creator owns the org
    expect(access.can("goauth.org.invites.create")).toBe(true);
  });
});

describe("refreshSession", () => {
  test("middleware refreshes a session with only the refresh cookie; the page then reads it", async () => {
    const { browser } = await signedInBrowser();
    browser.cookies.delete("goauth_session");
    const refreshBefore = browser.cookies.get("goauth_refresh");

    const headers = new Headers();
    const result = await refreshSession(requestFrom(browser.cookies), { baseUrl: FULL_URL, setCookie: headers });
    expect(result.status).toBe("signedIn");
    // The page in the same request reads the session with the updated header.
    const page = await getSession(new Headers({ cookie: result.cookie ?? "" }), { baseUrl: FULL_URL });
    expect(page.status).toBe("signedIn");
    // And the browser receives the rotated pair.
    deliver(browser.cookies, headers);
    expect(browser.cookies.get("goauth_refresh")).not.toBe(refreshBefore);
    expect((await getSession(requestFrom(browser.cookies), { baseUrl: FULL_URL })).status).toBe("signedIn");
  });

  test("a signed-out visitor stays signed out", async () => {
    const result = await refreshSession(requestFrom(new Map([["goauth_refresh", "not-a-token"]])), { baseUrl: FULL_URL, setCookie: () => {} });
    expect(result.status).toBe("signedOut");
  });
});

describe("admin session", () => {
  test("reads, lists and refreshes the admin panel's session", async () => {
    const a = await adminSignIn();
    const cookies = a.browser.cookies;
    expect((await getAdminSession(requestFrom(cookies), { baseUrl: FULL_URL })).status).toBe("signedIn");
    // The admin cookie is not an app session.
    expect((await getSession(requestFrom(cookies), { baseUrl: FULL_URL })).status).toBe("signedOut");

    const { users } = await createReadOnlyAdminClient(requestFrom(cookies), { baseUrl: FULL_URL }).admin.users.list({ limit: 1 });
    expect(users).toHaveLength(1);

    cookies.delete("goauth_admin_session");
    expect((await getAdminSession(requestFrom(cookies), { baseUrl: FULL_URL })).status).toBe("refreshRequired");
    const headers = new Headers();
    const refreshed = await refreshAdminSession(requestFrom(cookies), { baseUrl: FULL_URL, setCookie: headers });
    expect(refreshed.status).toBe("signedIn");
    deliver(cookies, headers);
    expect((await getAdminSession(requestFrom(cookies), { baseUrl: FULL_URL })).status).toBe("signedIn");
  });
});
