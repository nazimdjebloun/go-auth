import { parseCookieHeader, parseSetCookie, readSetCookies, removesCookie } from "../cookies.js";
import type { CookieAdapter } from "./types.js";

/**
 * The cookies a server-side client sends: the forwarded `cookies.get()`,
 * with the ones go-auth set during this client's life layered over them, so
 * later requests see the CSRF cookie after a bootstrap and a session go-auth
 * rotated. Without an adapter (a browser) it holds nothing.
 */
export class CookieJar {
  private readonly set = new Map<string, string | null>();
  private warned = false;

  constructor(
    private readonly adapter: CookieAdapter | undefined,
    /** Whether a `Set-Cookie` without an adapter is lost: no browser or custom fetch keeps it. */
    private readonly lostWithoutAdapter: () => boolean,
  ) {}

  /** The forwarded cookies with the ones go-auth set since applied. */
  async cookies(): Promise<Map<string, string>> {
    const cookies = parseCookieHeader(await this.adapter?.get());
    for (const [name, value] of this.set) {
      if (value === null) cookies.delete(name);
      else cookies.set(name, value);
    }
    return cookies;
  }

  /** The `Cookie` header to send, or `undefined` for none. */
  async header(): Promise<string | undefined> {
    if (!this.adapter && this.set.size === 0) return undefined;
    const cookies = await this.cookies();
    if (cookies.size === 0) return undefined;
    return [...cookies].map(([name, value]) => `${name}=${value}`).join("; ");
  }

  /** Records go-auth's `Set-Cookie` headers and relays them through the adapter. */
  async receive(res: Response): Promise<void> {
    const setCookies = readSetCookies(res.headers);
    if (setCookies.length === 0) return;
    if (this.adapter) {
      for (const line of setCookies) {
        const cookie = parseSetCookie(line);
        if (cookie) this.set.set(cookie.name, removesCookie(cookie) ? null : cookie.value);
      }
    }
    if (this.adapter?.set) {
      await this.adapter.set(setCookies);
    } else if (!this.warned && (this.adapter || this.lostWithoutAdapter())) {
      this.warned = true;
      console.warn(
        "@go-auth/client: go-auth sent Set-Cookie but this client cannot relay it (no `cookies.set`). " +
          "If the session was refreshed, the browser keeps a rotated token and is signed out later. " +
          "Pass `cookies: { get, set }`, or call go-auth from code that can write cookies.",
      );
    }
  }
}
