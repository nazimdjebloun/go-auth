// Shared by the client guards and the server entry, so both send a visitor
// to the same sign-in URL and read the same return address.

/** The sign-in page's query parameter holding the page to return to. */
export const RETURN_TO_PARAM = "next";

/**
 * The request header `proxy` sets to the page being requested (path and
 * query), so a server component's `requireSession` knows where to come back
 * to. Only used to build the sign-in link: the sign-in page checks the value
 * with `safeRedirect` before following it.
 */
export const PATH_HEADER = "x-go-auth-path";

/** The sign-in page's URL, with the page to come back to after signing in. */
export function signInHref(signInPath: string, returnTo?: string | null): string {
  if (!returnTo || returnTo === signInPath || !returnTo.startsWith("/") || returnTo.startsWith("//")) return signInPath;
  const separator = signInPath.includes("?") ? "&" : "?";
  return `${signInPath}${separator}${RETURN_TO_PARAM}=${encodeURIComponent(returnTo)}`;
}

/** Whether `pathname` is `prefix` or a page under it (`/orgs` matches `/orgs/1`, not `/orgsx`). */
export function underPath(pathname: string, prefix: string): boolean {
  if (prefix === "/") return true;
  const base = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
  return pathname === base || pathname.startsWith(`${base}/`);
}
