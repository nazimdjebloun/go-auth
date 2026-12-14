/**
 * `@go-auth/client/cookies`: the `Cookie` and `Set-Cookie` parsing a client
 * on a server needs. The transport's cookie jar, `@go-auth/ssr` and every
 * framework package use these, so a framework whose cookie API takes
 * objects (`cookies().set(name, value, options)`) does not parse go-auth's
 * `Set-Cookie` headers again.
 */

/** One `Set-Cookie` header, parsed. */
export interface SetCookie {
  name: string;
  /** The value exactly as sent (not URL-decoded). */
  value: string;
  path?: string;
  domain?: string;
  /** Seconds; `0` or less deletes the cookie. */
  maxAge?: number;
  expires?: Date;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: "lax" | "strict" | "none";
  partitioned?: boolean;
}

/** One `Set-Cookie` header value; `null` when it names no cookie. Unknown or malformed attributes are skipped. */
export function parseSetCookie(header: string): SetCookie | null {
  const [pair = "", ...attributes] = header.split(";");
  const eq = pair.indexOf("=");
  if (eq <= 0) return null;
  const cookie: SetCookie = { name: pair.slice(0, eq).trim(), value: pair.slice(eq + 1).trim() };
  if (!cookie.name) return null;
  for (const attribute of attributes) {
    const at = attribute.indexOf("=");
    const key = (at < 0 ? attribute : attribute.slice(0, at)).trim().toLowerCase();
    const value = at < 0 ? "" : attribute.slice(at + 1).trim();
    switch (key) {
      case "path":
        cookie.path = value;
        break;
      case "domain":
        cookie.domain = value;
        break;
      case "max-age": {
        const seconds = Number(value);
        if (value !== "" && Number.isInteger(seconds)) cookie.maxAge = seconds;
        break;
      }
      case "expires": {
        const date = new Date(value);
        if (!Number.isNaN(date.getTime())) cookie.expires = date;
        break;
      }
      case "httponly":
        cookie.httpOnly = true;
        break;
      case "secure":
        cookie.secure = true;
        break;
      case "samesite": {
        const mode = value.toLowerCase();
        if (mode === "lax" || mode === "strict" || mode === "none") cookie.sameSite = mode;
        break;
      }
      case "partitioned":
        cookie.partitioned = true;
        break;
    }
  }
  return cookie;
}

/**
 * Whether a `Set-Cookie` removes its cookie rather than setting it: an empty
 * value, `Max-Age` of zero or less, or an `Expires` in the past. `Max-Age`
 * wins over `Expires`, as in browsers.
 */
export function removesCookie(cookie: SetCookie, now: number = Date.now()): boolean {
  if (cookie.value === "") return true;
  if (cookie.maxAge !== undefined) return cookie.maxAge <= 0;
  return cookie.expires !== undefined && cookie.expires.getTime() <= now;
}

/** A `Cookie` request header as a map from name to (raw) value. */
export function parseCookieHeader(header: string | null | undefined): Map<string, string> {
  const cookies = new Map<string, string>();
  if (!header) return cookies;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0) cookies.set(part.slice(0, eq).trim(), part.slice(eq + 1).trim());
  }
  return cookies;
}

/** A `Cookie` request header for `cookies`, or `null` when there are none. */
export function formatCookieHeader(cookies: ReadonlyMap<string, string>): string | null {
  return cookies.size ? [...cookies].map(([name, value]) => `${name}=${value}`).join("; ") : null;
}

/** A `Cookie` header with `Set-Cookie` lines applied: new values replace, removed cookies go. */
export function applySetCookies(header: string | null | undefined, setCookies: readonly string[]): string | null {
  const cookies = parseCookieHeader(header);
  for (const line of setCookies) {
    const cookie = parseSetCookie(line);
    if (!cookie) continue;
    if (removesCookie(cookie)) cookies.delete(cookie.name);
    else cookies.set(cookie.name, cookie.value);
  }
  return formatCookieHeader(cookies);
}

/** Every `Set-Cookie` header of a response, also where `Headers` folds them into one. */
export function readSetCookies(headers: Headers): string[] {
  const all = (headers as Headers & { getSetCookie?: () => string[] }).getSetCookie;
  if (typeof all === "function") return all.call(headers);
  const joined = headers.get("set-cookie");
  // Split a folded header on commas that start a new name=value pair (not
  // the comma inside an Expires date).
  return joined ? joined.split(/,(?=\s*[^;=\s]+=)/).map((s) => s.trim()) : [];
}
