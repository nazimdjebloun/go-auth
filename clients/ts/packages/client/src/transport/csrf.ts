import { abortable } from "./deadline.js";
import { peekEnvelope } from "./decode.js";

/** The header go-auth reads the CSRF token from, and sends a rotated one in. */
export const CSRF_HEADER = "X-CSRF-Token";

/** Methods go-auth's CSRF middleware lets through without a token. */
export const SAFE_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "OPTIONS"]);

/** The codes of a token go-auth's middleware rejected before the handler ran. */
const RETRY_CODES: ReadonlySet<string> = new Set(["csrf_token_required", "csrf_token_invalid", "csrf_token_mismatch"]);

/**
 * The CSRF token of one client: requested once (`GET /auth/csrf-token`),
 * shared by concurrent first writes, replaced when go-auth rotates it, and
 * renewed when go-auth rejects it.
 */
export class CsrfToken {
  private token: string | null = null;
  private pending: Promise<string> | null = null;

  constructor(
    /** Requests a new token from go-auth. */
    private readonly bootstrap: () => Promise<string>,
    /** A token the browser already holds (its forwarded CSRF cookie on a server), if any. */
    private readonly forwarded: () => Promise<string | undefined>,
  ) {}

  /** The current token, requesting one when there is none. */
  async get(signal: AbortSignal | undefined): Promise<string> {
    if (this.token) return this.token;
    // On a server, the browser's CSRF cookie is forwarded with every request:
    // its value is the token, so no bootstrap request is needed. One that is
    // stale fails the write as csrf_token_invalid, and the retry bootstraps.
    const forwarded = await this.forwarded();
    if (forwarded) return (this.token = forwarded);
    return this.request(signal);
  }

  /** A token other than `used`: a newer one another response rotated in, or a new one. */
  async renew(used: string | undefined, signal: AbortSignal | undefined): Promise<string> {
    if (this.token && this.token !== used) return this.token;
    this.token = null;
    return this.request(signal);
  }

  /** go-auth sent a new token with a response. */
  rotate(token: string): void {
    this.token = token;
  }

  /** Forgets the token: the next write requests a new one. */
  reset(): void {
    this.token = null;
  }

  /**
   * Sends a write with the token, and once more with a new token when
   * go-auth's middleware rejected it: that happens before the handler runs,
   * so the retry is safe. `canRepeat` is false for a body that can be read
   * only once (a stream).
   */
  async send(signal: AbortSignal | undefined, attempt: (token: string) => Promise<Response>, canRepeat = true): Promise<Response> {
    let token = await this.get(signal);
    let res = await attempt(token);
    if (canRepeat && res.status === 403) {
      const code = (await peekEnvelope(res))?.error;
      if (code !== undefined && RETRY_CODES.has(code)) {
        token = await this.renew(token, signal);
        res = await attempt(token);
      }
    }
    return res;
  }

  private request(signal: AbortSignal | undefined): Promise<string> {
    // Concurrent first writes share one request. It is not tied to any single
    // caller's signal, so one aborted caller cannot fail the rest.
    this.pending ??= this.bootstrap()
      .then((token) => (this.token = token))
      .finally(() => {
        this.pending = null;
      });
    return signal ? abortable(this.pending, signal) : this.pending;
  }
}
