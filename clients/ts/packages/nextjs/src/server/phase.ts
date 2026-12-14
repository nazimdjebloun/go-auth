// Whether the code running now may set cookies, so `client()` can refuse to
// run where it could not deliver a rotated session to the browser.
//
// Next.js has no public API for this. It keeps the request being handled in
// an AsyncLocalStorage that `next/headers` reads (the `.external` module is
// shared by every bundle of the app), and allows `cookies().set()` only while
// the request's `phase` is "action": server actions and route handlers.
// Pages render in "render", `after()` callbacks run in "after". If a Next.js
// version stores this differently, the check answers "unknown" and `client()`
// falls back to explaining the cookie error when it happens.
import { workUnitAsyncStorage } from "next/dist/server/app-render/work-unit-async-storage.external.js";

/**
 * `true` in a server action or route handler, `false` while a page renders
 * (or in `after()`), `undefined` when it cannot tell: outside a request
 * Next.js is handling, or in a store this code does not recognize.
 */
export function cookiesWritable(): boolean | undefined {
  try {
    const store = workUnitAsyncStorage?.getStore?.() as { type?: unknown; phase?: unknown } | undefined;
    if (!store || store.type !== "request" || typeof store.phase !== "string") return undefined;
    return store.phase === "action";
  } catch {
    return undefined;
  }
}
