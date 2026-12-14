import { describe, expect, test } from "vitest";
import { createReadOnlyClient, type FetchLike } from "../../src/index.js";
import { dedupeReads } from "../../src/dedupe.js";

/** A fetch that answers each call after `release()` and counts the calls by URL. */
function slowBackend() {
  const calls: { url: string; signal: AbortSignal | null | undefined }[] = [];
  const waiting: (() => void)[] = [];
  const fetch: FetchLike = (url, init) => {
    calls.push({ url, signal: init.signal });
    return new Promise<Response>((resolve, reject) => {
      init.signal?.addEventListener("abort", () => reject(init.signal!.reason), { once: true });
      waiting.push(() => resolve(Response.json({ url, n: calls.length })));
    });
  };
  const release = () => {
    for (const go of waiting.splice(0)) go();
  };
  return { fetch, calls, release };
}

describe("dedupeReads", () => {
  test("identical GETs share one request, and each caller reads its own body", async () => {
    const be = slowBackend();
    const fetch = dedupeReads(be.fetch);
    const a = fetch("http://x/a", { method: "GET", headers: { cookie: "s=1" } });
    const b = fetch("http://x/a", { method: "GET", headers: { cookie: "s=1" } });
    be.release();
    const [ra, rb] = await Promise.all([a, b]);
    expect(await ra.json()).toEqual(await rb.json());
    expect(be.calls).toHaveLength(1);
    // Kept for the function's life: a later identical call sends nothing.
    expect(await (await fetch("http://x/a", { method: "GET", headers: { cookie: "s=1" } })).json()).toMatchObject({ url: "http://x/a" });
    expect(be.calls).toHaveLength(1);
  });

  test("a different URL, header or init field is a different request", async () => {
    const be = slowBackend();
    const fetch = dedupeReads(be.fetch);
    const all = [
      fetch("http://x/a", { method: "GET" }),
      fetch("http://x/a?offset=1", { method: "GET" }),
      fetch("http://x/a", { method: "GET", headers: { "x-extra": "1" } }),
      fetch("http://x/a", { method: "GET", next: { tags: ["t1"] } } as RequestInit),
      fetch("http://x/a", { method: "GET", next: { tags: ["t2"] } } as RequestInit),
      fetch("http://x/a", { method: "HEAD" }),
    ];
    be.release();
    await Promise.all(all);
    expect(be.calls).toHaveLength(6);
  });

  test("other methods pass through every time", async () => {
    const be = slowBackend();
    const fetch = dedupeReads(be.fetch);
    const all = [fetch("http://x/a", { method: "POST" }), fetch("http://x/a", { method: "POST" })];
    be.release();
    await Promise.all(all);
    expect(be.calls).toHaveLength(2);
  });

  test("one caller giving up does not fail the others", async () => {
    const be = slowBackend();
    const fetch = dedupeReads(be.fetch);
    const quitter = new AbortController();
    const a = fetch("http://x/a", { method: "GET", signal: quitter.signal });
    const b = fetch("http://x/a", { method: "GET" });
    quitter.abort(new Error("gave up"));
    await expect(a).rejects.toThrow("gave up");
    expect(be.calls[0]!.signal!.aborted).toBe(false);
    be.release();
    expect((await b).status).toBe(200);
    expect(be.calls).toHaveLength(1);
  });

  test("when every caller gives up the request is aborted, and the next call sends it again", async () => {
    const be = slowBackend();
    const fetch = dedupeReads(be.fetch);
    const one = new AbortController();
    const two = new AbortController();
    const a = fetch("http://x/a", { method: "GET", signal: one.signal });
    const b = fetch("http://x/a", { method: "GET", signal: two.signal });
    one.abort(new Error("timeout"));
    two.abort(new Error("timeout"));
    await expect(Promise.all([a, b])).rejects.toThrow("timeout");
    expect(be.calls[0]!.signal!.aborted).toBe(true);

    const c = fetch("http://x/a", { method: "GET" });
    be.release();
    expect((await c).status).toBe(200);
    expect(be.calls).toHaveLength(2);
  });

  test("an already-aborted signal rejects without a request", async () => {
    const be = slowBackend();
    const fetch = dedupeReads(be.fetch);
    await expect(fetch("http://x/a", { method: "GET", signal: AbortSignal.abort(new Error("no")) })).rejects.toThrow("no");
    expect(be.calls).toHaveLength(0);
  });

  test("a failed request is forgotten", async () => {
    let n = 0;
    const fetch = dedupeReads(async () => {
      n++;
      if (n === 1) throw new TypeError("fetch failed");
      return Response.json({ ok: true });
    });
    await expect(fetch("http://x/a", { method: "GET" })).rejects.toThrow("fetch failed");
    expect((await fetch("http://x/a", { method: "GET" })).status).toBe(200);
    expect(n).toBe(2);
  });

  test("an error status is an answer: shared like any other", async () => {
    let n = 0;
    const fetch = dedupeReads(async () => {
      n++;
      return Response.json({ error: "org_member_not_found", message: "" }, { status: 404 });
    });
    const [a, b] = await Promise.all([fetch("http://x/a", { method: "GET" }), fetch("http://x/a", { method: "GET" })]);
    expect([a.status, b.status]).toEqual([404, 404]);
    expect(n).toBe(1);
  });
});

describe("createReadOnlyClient dedupe", () => {
  const ORGS = { orgs: [{ id: "o1", name: "Acme" }], total: 1 };
  const counting = () => {
    const seen: string[] = [];
    const fetch: FetchLike = async (url) => {
      seen.push(url);
      return Response.json(url.endsWith("/auth/csrf-token") ? { token: "csrf" } : ORGS);
    };
    return { fetch, seen };
  };
  const request = new Request("https://app.example.com/", { headers: { cookie: "goauth_session=tok" } });

  test("off by default: every call is a request", async () => {
    const be = counting();
    const goAuth = createReadOnlyClient(request, { baseUrl: "http://go-auth.test", fetch: be.fetch });
    await Promise.all([goAuth.orgs.list({ limit: 100 }), goAuth.orgs.list({ limit: 100 })]);
    expect(be.seen).toHaveLength(2);
  });

  test("on: identical calls are one request, different parameters are not", async () => {
    const be = counting();
    const goAuth = createReadOnlyClient(request, { baseUrl: "http://go-auth.test", fetch: be.fetch, dedupe: true });
    const [a, b] = await Promise.all([goAuth.orgs.list({ limit: 100 }), goAuth.orgs.list({ limit: 100 })]);
    expect(a).toEqual(ORGS);
    expect(b).toEqual(ORGS);
    await goAuth.orgs.list({ limit: 100 });
    expect(be.seen).toHaveLength(1);
    await goAuth.orgs.list({ limit: 20 });
    expect(be.seen).toHaveLength(2);
  });

  test("on: writes are still rejected before they reach go-auth", async () => {
    const be = counting();
    const goAuth = createReadOnlyClient(request, { baseUrl: "http://go-auth.test", fetch: be.fetch, dedupe: true });
    await expect(goAuth.orgs.create({ name: "Acme", slug: "acme" })).rejects.toThrow(/cannot send POST/);
  });

  test("on, with a path baseUrl and no fetch: the transport still explains the path", async () => {
    const goAuth = createReadOnlyClient(request, { baseUrl: "/api", dedupe: true });
    await expect(goAuth.orgs.list()).rejects.toThrow(/is a path, which only works in a browser/);
  });
});
