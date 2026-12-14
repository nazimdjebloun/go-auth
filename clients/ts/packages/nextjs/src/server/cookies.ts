// go-auth's Set-Cookie headers, as the cookie objects Next.js's `cookies()`
// store takes. Parsing is @go-auth/client's, shared with every package.
import { parseSetCookie, type SetCookie } from "@go-auth/ssr";

/**
 * One `Set-Cookie` header value as `(await cookies()).set(cookie)` takes it;
 * `null` when it names no cookie. The value is URL-decoded: Next.js encodes
 * cookie values when it writes them, so a value go-auth already encoded
 * must not be encoded twice.
 */
export function nextCookieOf(header: string): SetCookie | null {
  const cookie = parseSetCookie(header);
  return cookie && { ...cookie, value: decode(cookie.value) };
}

function decode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}
