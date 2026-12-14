// The session `proxy` already checked, handed to the page it lets through, so
// the page's `getSession()` does not ask go-auth a second time.
//
// The session travels in a request header that `proxy` sets on the request
// Next.js renders (never on the response). A visitor could send that header
// themselves to a page the proxy does not run for, so it is signed with an
// HMAC key that never leaves this process, bound to the request's cookies,
// and expires after a few seconds: `getSession()` only takes a value this
// process signed for these cookies, and asks go-auth otherwise.

/** The request header carrying the session from `proxy` to the page. */
export const SESSION_HEADER = "x-go-auth-session";

/** How long a handed-over session is good for: the time between proxy and render. */
const MAX_AGE_MS = 30_000;

// One key per server process, shared by every copy of this module (proxy.ts
// and the app are bundled separately but run in one process). Where they do
// not share a process, signatures fail and the page asks go-auth: correct,
// one request slower.
const KEY = Symbol.for("@go-auth/nextjs.session-key");

function signingKey(): Promise<CryptoKey> {
  const holder = globalThis as { [KEY]?: Promise<CryptoKey> };
  holder[KEY] ??= crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]) as Promise<CryptoKey>;
  return holder[KEY];
}

/**
 * Milliseconds on this process's clock. Not `Date.now()`: Next.js rejects
 * that while prerendering a server component, and proxy and page share the
 * process, so its own clock is all the expiry needs.
 */
function clock(): number {
  return performance.timeOrigin + performance.now();
}

/** The header value for `session`, bound to the `Cookie` header the page renders with. */
export async function seal(session: object, cookie: string | null, now = clock()): Promise<string> {
  const payload = toBase64Url(
    new TextEncoder().encode(JSON.stringify({ session, cookie: await digest(cookie), expires: now + MAX_AGE_MS })),
  );
  const signature = await crypto.subtle.sign("HMAC", await signingKey(), new TextEncoder().encode(payload));
  return `${payload}.${toBase64Url(new Uint8Array(signature))}`;
}

/**
 * The session in a header value this process sealed for this `Cookie`
 * header and that has not expired, else `undefined`.
 */
export async function unseal(value: string | null | undefined, cookie: string | null, now = clock()): Promise<unknown> {
  if (!value) return undefined;
  const dot = value.indexOf(".");
  if (dot <= 0) return undefined;
  const payload = value.slice(0, dot);
  try {
    const valid = await crypto.subtle.verify(
      "HMAC",
      await signingKey(),
      fromBase64Url(value.slice(dot + 1)),
      new TextEncoder().encode(payload),
    );
    if (!valid) return undefined;
    const sealed = JSON.parse(new TextDecoder().decode(fromBase64Url(payload))) as { session: unknown; cookie: string; expires: number };
    if (typeof sealed.expires !== "number" || sealed.expires <= now) return undefined;
    return sealed.cookie === (await digest(cookie)) ? sealed.session : undefined;
  } catch {
    return undefined;
  }
}

/** A SHA-256 of the cookie header: binds the seal to it without copying the tokens. */
async function digest(cookie: string | null): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(cookie ?? ""))));
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
