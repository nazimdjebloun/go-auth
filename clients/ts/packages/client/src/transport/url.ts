import type { QueryValue } from "./types.js";

/** The page's `http(s)` URL, or `undefined` outside a browser. */
export function pageHref(): string | undefined {
  const href = (globalThis as { location?: { href?: string } }).location?.href;
  return href && /^https?:/i.test(href) ? href : undefined;
}

const ABSOLUTE = /^https?:\/\//i;

/** `path` below `base` (unless it is an absolute URL), with the query string. */
export function buildUrl(base: string, path: string, query?: Record<string, QueryValue>): string {
  let url = ABSOLUTE.test(path) ? path : base + path;
  if (query) {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(query)) {
      if (value === undefined || value === null || value === "") continue;
      // go-auth reads a list as one comma-separated value.
      if (Array.isArray(value)) {
        if (value.length > 0) params.append(key, value.map(String).join(","));
      } else {
        params.append(key, String(value));
      }
    }
    const qs = params.toString();
    if (qs) url += (url.includes("?") ? "&" : "?") + qs;
  }
  return url;
}

/**
 * Whether `url` is on `base`'s origin, resolved the way fetch will: "//host/x",
 * "/\host/x" and " //host" leave the page, and a path is on the page's
 * origin, which is the base's only when the base is a path too.
 */
export function sameOrigin(url: string, base: string): boolean {
  const reference = pageHref() ?? "http://relative.invalid/";
  try {
    return new URL(url, reference).origin === new URL(base || "/", reference).origin;
  } catch {
    return false;
  }
}

/**
 * Throws when the global fetch would have to resolve a relative URL without
 * a page: say so rather than report the go-auth server as unreachable.
 */
export function assertResolvable(url: string, customFetch: boolean, what: string, baseUrl?: string): void {
  if (customFetch || ABSOLUTE.test(url) || pageHref()) return;
  const cause =
    baseUrl !== undefined && !ABSOLUTE.test(baseUrl)
      ? `baseUrl "${baseUrl}" is a path, which only works in a browser`
      : "a relative URL only resolves in a browser";
  throw new TypeError(
    `@go-auth/client: cannot ${what} ${url}: ${cause}. ` +
      'On a server, pass an absolute URL such as "https://auth.example.com" (@go-auth/ssr and @go-auth/nextjs/server do this for you).',
  );
}
