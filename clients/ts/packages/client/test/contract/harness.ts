/**
 * Helpers for contract tests against tools/testserver. Start the servers with
 * `pnpm testserver` (full on :8090, minimal on :8091) or point
 * GOAUTH_FULL_URL / GOAUTH_MINIMAL_URL elsewhere.
 */
import { createGoAuthClient, type CookieAdapter, type FeatureFlags, type FetchLike } from "../../src/index.js";
import { createGoAuthAdminClient, type AdminFeatureFlags } from "../../src/admin.js";

export const FULL_URL = process.env.GOAUTH_FULL_URL ?? "http://127.0.0.1:8090";
export const MINIMAL_URL = process.env.GOAUTH_MINIMAL_URL ?? "http://127.0.0.1:8091";
/** The server's App.BaseURL, which it accepts as Origin. */
export const ORIGIN = process.env.GOAUTH_ORIGIN ?? "http://localhost:3100";
export const ADMIN = { email: "admin@example.com", password: "Admin-password-1" };
export const PASSWORD = "Password-1234";

/**
 * A browser stand-in: one cookie jar per "browser". Clients reach it through
 * the SDK's server-side `cookies` adapter and `origin` option, so the contract
 * suites also exercise that path; `fetch` is for raw requests the SDK does not
 * make (provider consent pages).
 */
export class Browser {
  readonly cookies = new Map<string, string>();

  /** The SDK's `cookies` option. */
  readonly adapter: CookieAdapter = {
    get: () => this.header(),
    set: (lines) => {
      for (const line of lines) this.keep(line);
    },
  };

  readonly fetch: FetchLike = async (input, init = {}) => {
    const headers = new Headers(init.headers);
    headers.set("Origin", ORIGIN);
    const cookie = this.header();
    if (cookie) headers.set("Cookie", cookie);
    const res = await fetch(input, { ...init, headers });
    for (const line of res.headers.getSetCookie()) this.keep(line);
    return res;
  };

  private header(): string | null {
    return this.cookies.size ? [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; ") : null;
  }

  private keep(line: string) {
    const [pair = "", ...attrs] = line.split(";");
    const eq = pair.indexOf("=");
    const name = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1).trim();
    const expired = attrs.some((a) => {
      const [k = "", v = ""] = a.split("=").map((s) => s.trim());
      if (k.toLowerCase() === "max-age") return Number(v) <= 0;
      if (k.toLowerCase() === "expires") return Date.parse(v) <= Date.now();
      return false;
    });
    if (expired || value === "") this.cookies.delete(name);
    else this.cookies.set(name, value);
  }
}

const serverSide = (browser: Browser) => ({ cookies: browser.adapter, origin: ORIGIN, crossTab: false });

export function app<const F extends FeatureFlags = {}>(baseUrl = FULL_URL, features?: F, browser = new Browser()) {
  const client = createGoAuthClient({ baseUrl, ...serverSide(browser), ...(features ? { features } : {}) });
  return Object.assign(client, { browser });
}

export function admin<const F extends AdminFeatureFlags = {}>(baseUrl = FULL_URL, features?: F, browser = new Browser()) {
  const client = createGoAuthAdminClient({ baseUrl, ...serverSide(browser), ...(features ? { features } : {}) });
  return Object.assign(client, { browser });
}

let seq = 0;
/** A unique address per call so tests never collide on the shared server. */
export function email(label = "user"): string {
  seq += 1;
  return `${label}-${Date.now().toString(36)}-${seq}@example.com`;
}

interface Mail {
  to: string;
  subject: string;
  kind: string;
  data: Record<string, unknown>;
}

async function messages(baseUrl: string, to: string): Promise<Mail[]> {
  const res = await fetch(`${baseUrl}/__dev/mail?to=${encodeURIComponent(to)}`);
  return ((await res.json()) as { messages: Mail[] }).messages;
}

/**
 * Opens `to`'s mailbox before an action; the helpers then wait for mail that
 * arrived after this point. Some mail is sent in the background, so they poll.
 */
export async function inbox(baseUrl: string, to: string) {
  const seen = (await messages(baseUrl, to)).length;
  // `anyAge` also accepts mail sent before the inbox was opened: go-auth
  // reports codeSent: false when a still-valid code is reused.
  const next = async (kind: string, anyAge = false): Promise<Record<string, unknown>> => {
    const deadline = Date.now() + 5000;
    for (;;) {
      const all = await messages(baseUrl, to); // newest first
      const found = (anyAge ? all : all.slice(0, all.length - seen)).find((m) => m.kind === kind);
      if (found) return found.data;
      if (Date.now() > deadline) throw new Error(`no new ${kind} mail to ${to}`);
      await new Promise((r) => setTimeout(r, 50));
    }
  };
  return {
    next,
    async code(kind: string, anyAge = false): Promise<string> {
      const data = await next(kind, anyAge);
      if (typeof data.Code !== "string") throw new Error(`${kind} mail has no Code`);
      return data.Code;
    },
    /** The `token` query parameter of a link in the mail, which the API takes as `code`. */
    async token(kind: string, field: string): Promise<string> {
      const data = await next(kind);
      const token = new URL(String(data[field])).searchParams.get("token");
      if (!token) throw new Error(`${kind} mail ${field} has no token`);
      return token;
    },
  };
}

export async function serverUp(baseUrl: string): Promise<boolean> {
  try {
    const res = await fetch(`${baseUrl}/__dev/health`, { signal: AbortSignal.timeout(2000) });
    return res.ok;
  } catch {
    return false;
  }
}

/** Signs the seeded administrator in, answering the email code go-auth asks admins for. */
export async function adminSignIn(baseUrl = FULL_URL) {
  const a = admin(baseUrl);
  const box = await inbox(baseUrl, ADMIN.email);
  const res = await a.signIn.email(ADMIN);
  if (res.step === "two_factor") await a.twoFactor.verify({ code: await box.code("2fa", !res.codeSent) });
  if (a.store.getSnapshot().status !== "signedIn") throw new Error(`admin sign-in ended in ${a.store.getSnapshot().status}`);
  return a;
}
