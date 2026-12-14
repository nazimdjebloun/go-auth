import { afterEach, describe, expect, test, vi } from "vitest";
import { createGoAuthClient } from "../../src/index.js";
import { ENDPOINTS } from "../../src/endpoints/tree.js";
import {
  accessTargetOf,
  changesOf,
  checkPermission,
  FORGET_AFTER_MS,
  goAuthQueries,
  keyHash,
  keyStartsWith,
  ownChangesOf,
  pagedState,
  prefetch,
  prefetchedValue,
  ResourceCache,
  resourceActive,
  resourceCacheOf,
  REVALIDATE_AFTER_MS,
  type Query,
  type ResourceKey,
} from "../../src/resources/index.js";
import { apiError, json, ME, mockFetch, SESSION, USER } from "./mock.js";

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

afterEach(() => {
  vi.restoreAllMocks();
});

describe("keys", () => {
  test("the hash ignores property order and undefined values", () => {
    expect(keyHash(["orgs", "list", { limit: 5, search: "a" }])).toBe(keyHash(["orgs", "list", { search: "a", limit: 5, offset: undefined }]));
    expect(keyHash(["org", "a:b"])).not.toBe(keyHash(["org", "a", "b"]));
  });

  test("a key starts with itself and its parents only", () => {
    expect(keyStartsWith(["org", "o1", "members", "list", {}], ["org", "o1"])).toBe(true);
    expect(keyStartsWith(["org", "o1"], ["org", "o1"])).toBe(true);
    expect(keyStartsWith(["org", "o10"], ["org", "o1"])).toBe(false);
    expect(keyStartsWith(["orgs", "list", {}], ["org"])).toBe(false);
  });
});

describe("goAuthQueries", () => {
  test("keys follow the documented tree", () => {
    expect(goAuthQueries.sessions().key).toEqual(["sessions"]);
    expect(goAuthQueries.appAccess().key).toEqual(["access"]);
    expect(goAuthQueries.org("o1").key).toEqual(["org", "o1"]);
    expect(goAuthQueries.orgAccess("o1").key).toEqual(["org", "o1", "access"]);
    expect(goAuthQueries.orgMemberAccess("o1", "u1").key).toEqual(["org", "o1", "member", "u1", "access"]);
    expect(goAuthQueries.admin.user("u1").key).toEqual(["admin", "user", "u1"]);
    expect(goAuthQueries.admin.registrations({ from: "a", to: "b" }).key).toEqual(["admin", "stats", "registrations", { from: "a", to: "b" }]);
  });

  test("paged queries: org lists default to 100 rows, and the count is keyed by the filters alone", () => {
    const members = goAuthQueries.orgMembers("o1", { search: "ada", offset: 20, orderBy: "name" });
    expect(members.list.key).toEqual(["org", "o1", "members", "list", { limit: 100, search: "ada", offset: 20, orderBy: "name" }]);
    expect(members.count.key).toEqual(["org", "o1", "members", "count", { search: "ada" }]);
    expect(goAuthQueries.admin.users().list.key).toEqual(["admin", "users", "list", {}]); // go-auth's default page
  });

  test("a missing id gives null, so a binding skips loading", () => {
    expect(goAuthQueries.org(null)).toBeNull();
    expect(goAuthQueries.org(undefined)).toBeNull();
    expect(goAuthQueries.org("")).toBeNull();
    expect(goAuthQueries.orgMembers(null)).toBeNull();
    expect(goAuthQueries.orgMemberAccess("o1", null)).toBeNull();
    expect(goAuthQueries.admin.logins(null)).toBeNull();
  });

  test("loaders call the client and unwrap the list", async () => {
    const m = mockFetch({
      "GET /auth/orgs/o1/members": json(200, { members: [{ userId: "u1" }], limit: 100, offset: 0 }),
      "GET /auth/orgs/o1/members/count": json(200, { count: 7 }),
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const q = goAuthQueries.orgMembers("o1", { search: "ada" });
    await expect(q.list.load(client)).resolves.toEqual([{ userId: "u1" }]);
    await expect(q.count.load(client)).resolves.toBe(7);
    expect(m.requests[0]?.search.get("limit")).toBe("100");
    expect(m.requests[1]?.search.get("limit")).toBeNull();
    expect(m.requests[1]?.search.get("search")).toBe("ada");
  });

  test("access queries say their value carries methods", () => {
    expect(goAuthQueries.appAccess().hasMethods).toBe(true);
    expect(goAuthQueries.orgAccess("o1").hasMethods).toBe(true);
    expect(goAuthQueries.org("o1").hasMethods).toBeUndefined();
  });
});

describe("changesOf", () => {
  const writes = [...ENDPOINTS.values()].filter((e) => e.method !== "GET").map((e) => e.name);
  const sample = { orgId: "o1", userId: "u1" };

  test("sign-ins, codes and links change no cached data; org writes reload their org", () => {
    for (const name of ["signIn.email", "signOut", "password.forgot", "oauth.linkUrl", "account.changeName"]) {
      expect(ownChangesOf({ endpoint: name, input: sample }), name).toEqual({ refetch: [], stale: [] });
    }
    expect(ownChangesOf({ endpoint: "orgs.update", input: sample })).toEqual({ refetch: [["orgs"], ["org", "o1"]], stale: [] });
    expect(ownChangesOf({ endpoint: "orgs.leave", input: sample })).toEqual({ refetch: [["orgs"]], stale: [["org", "o1"]] });
  });

  test("every key a write reloads is one a query uses", () => {
    const q = goAuthQueries;
    const keys: ResourceKey[] = [
      q.sessions().key, q.appAccess().key, q.orgs().list.key, q.org("o1").key, q.orgMembers("o1").list.key,
      q.orgInvites("o1").list.key, q.orgRoles("o1").key, q.orgPermissions("o1").key, q.orgAccess("o1").key,
      q.orgMemberAccess("o1", "u1").key, q.userAppAccess("u1").key, q.appRoles().key, q.appPermissions().key,
      q.admin.users().list.key, q.admin.user("u1").key, q.admin.sessions().list.key, q.admin.stats().key,
    ];
    for (const name of writes) {
      const { refetch, stale } = changesOf({ endpoint: name, input: sample });
      for (const prefix of [...refetch, ...stale]) {
        expect(keys.some((key) => keyStartsWith(key, prefix)), `${name} → ${JSON.stringify(prefix)}`).toBe(true);
      }
    }
  });

  test("writes outside admin mark the admin lists stale; admin writes reload them", () => {
    expect(changesOf({ endpoint: "orgs.update", input: { orgId: "o1" } })).toEqual({ refetch: [["orgs"], ["org", "o1"]], stale: [["admin"]] });
    expect(changesOf({ endpoint: "admin.users.ban", input: { userId: "u1" } })).toEqual({ refetch: [["admin"], ["app"], ["access"]], stale: [] });
    expect(changesOf({ endpoint: "orgs.leave", input: { orgId: "o1" } })).toEqual({ refetch: [["orgs"]], stale: [["org", "o1"], ["admin"]] });
  });
});

describe("ResourceCache", () => {
  function signedIn(routes: Parameters<typeof mockFetch>[0] = {}) {
    const m = mockFetch(routes);
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch, initialState: { user: { ...USER, hasPassword: true }, session: SESSION } });
    return { m, client, cache: new ResourceCache(client) };
  }

  const counted = <T>(key: ResourceKey, value: T) => {
    const load = vi.fn(async () => value);
    return { load, query: { key, load } satisfies Query<T> };
  };

  test("shares one load between everything that shows the key", async () => {
    const { cache } = signedIn();
    const { load, query } = counted(["orgs", "list", {}], ["a"]);
    cache.subscribe(query.key, () => {});
    cache.ensure(query);
    cache.ensure(query);
    await settle();
    expect(load).toHaveBeenCalledTimes(1);
    expect(cache.snapshot(query.key)).toEqual({ data: ["a"], error: null, isLoading: false });
    expect(cache.snapshot(["orgs", "list", { limit: undefined }])).toBe(cache.snapshot(query.key)); // same key
  });

  test("a write reloads what it changed, and only what is shown", async () => {
    const { cache, client } = signedIn({ "POST /auth/2fa/enable": json(200, { message: "ok" }) });
    const sessions = counted(["sessions"], { sessions: [] });
    const orgs = counted(["orgs", "list", {}], []);
    cache.subscribe(sessions.query.key, () => {});
    cache.ensure(sessions.query);
    cache.ensure(orgs.query);
    await settle();
    await client.twoFactor.enable({ password: "pw" });
    await settle();
    expect(sessions.load).toHaveBeenCalledTimes(2);
    expect(orgs.load).toHaveBeenCalledTimes(1);
  });

  test("signing out empties it", async () => {
    const { cache, client } = signedIn({ "POST /auth/logout": json(200, { step: "sign_in", message: "bye" }) });
    const { query } = counted(["sessions"], { sessions: [] });
    const listener = vi.fn();
    cache.subscribe(query.key, listener);
    cache.ensure(query);
    await settle();
    await client.signOut();
    expect(cache.snapshot(query.key).isLoading).toBe(true);
    expect(listener).toHaveBeenCalled();
  });

  test("data shown again after a while reloads behind, and unshown data is forgotten", async () => {
    const { cache } = signedIn();
    let now = 1_000_000;
    vi.spyOn(Date, "now").mockImplementation(() => now);
    const { load, query } = counted(["orgs", "list", { offset: 0 }], ["a"]);

    const off = cache.subscribe(query.key, () => {});
    cache.ensure(query);
    await settle();
    off();
    now += REVALIDATE_AFTER_MS + 1;
    const offAgain = cache.subscribe(query.key, () => {});
    expect(cache.snapshot(query.key).data).toEqual(["a"]); // shown at once
    await settle();
    expect(load).toHaveBeenCalledTimes(2);

    offAgain();
    now += FORGET_AFTER_MS + 1;
    cache.subscribe(["orgs", "list", { offset: 20 }], () => {}); // a new key sweeps
    expect(cache.snapshot(query.key).isLoading).toBe(true);
  });

  /** A client whose auth events the test fires by hand. */
  function fakeClient() {
    const listeners = new Map<string, Array<(payload: unknown) => void>>();
    const client = {
      events: {
        on(event: string, listener: (payload: unknown) => void) {
          listeners.set(event, [...(listeners.get(event) ?? []), listener]);
          return () => {};
        },
      },
    };
    const fire = (event: string) => listeners.get(event)?.forEach((l) => l({}));
    return { cache: new ResourceCache(client as never), fire };
  }

  test("a load from before a sign-out does not forget the load that replaced it", async () => {
    const { cache, fire } = fakeClient();
    const answers: Array<(value: string) => void> = [];
    const load = vi.fn(() => new Promise<string>((resolve) => answers.push(resolve)));
    const query: Query<string> = { key: ["sessions"], load };
    cache.subscribe(query.key, () => {});
    cache.ensure(query); // load 1, for the first user
    fire("signedOut");
    fire("signedIn");
    cache.ensure(query); // load 2, for the new user
    answers[0]!("old user"); // load 1 settles late
    await settle();
    cache.ensure(query);
    const joined = cache.refetch(query.key); // joins load 2
    expect(load).toHaveBeenCalledTimes(2);
    answers[1]!("new user");
    await joined;
    expect(cache.snapshot(query.key).data).toBe("new user");
  });

  test("a sign-in or sign-out aborts loads in flight", async () => {
    const { cache, fire } = fakeClient();
    const signals: AbortSignal[] = [];
    const query: Query<string> = {
      key: ["sessions"],
      load: (_client, signal) => {
        signals.push(signal!);
        return new Promise<string>(() => {});
      },
    };
    cache.subscribe(query.key, () => {});
    cache.ensure(query);
    expect(signals[0]?.aborted).toBe(false);
    fire("signedOut");
    expect(signals[0]?.aborted).toBe(true);
    expect((signals[0]?.reason as Error).name).toBe("AbortError");
    expect(cache.snapshot(query.key).isLoading).toBe(true);
  });

  test("goAuthQueries loaders send the cache's signal with the request", async () => {
    const seen: Array<AbortSignal | undefined> = [];
    const client = createGoAuthClient({
      baseUrl: "",
      fetch: (_url, init) => {
        seen.push(init.signal ?? undefined);
        return new Promise<Response>((_resolve, reject) => {
          // Like fetch: an already-aborted signal rejects at once.
          if (init.signal?.aborted) reject(init.signal.reason);
          init.signal?.addEventListener("abort", () => reject(init.signal!.reason), { once: true });
        });
      },
    });
    const controller = new AbortController();
    const loading = goAuthQueries.sessions().load(client, controller.signal);
    controller.abort(new Error("gone"));
    await expect(loading).rejects.toThrow("gone");
    expect(seen[0]?.aborted).toBe(true);
    // Paged queries too.
    const paged = goAuthQueries.orgs();
    const again = new AbortController();
    const rows = paged.list.load(client, again.signal);
    again.abort(new Error("gone"));
    await expect(rows).rejects.toThrow("gone");
  });

  test("a loader that throws synchronously becomes the entry's error", async () => {
    const { cache } = fakeClient();
    const failure = new Error("bad query");
    const query: Query<string> = {
      key: ["sessions"],
      load: () => {
        throw failure;
      },
    };
    cache.subscribe(query.key, () => {});
    expect(() => cache.ensure(query)).not.toThrow();
    await settle();
    expect(cache.snapshot(query.key)).toEqual({ data: undefined, error: failure, isLoading: false });
  });

  test("one cache per client", () => {
    const a = createGoAuthClient({ baseUrl: "" });
    expect(resourceCacheOf(a)).toBe(resourceCacheOf(a));
    expect(resourceCacheOf(a)).not.toBe(resourceCacheOf(createGoAuthClient({ baseUrl: "" })));
  });

  test("loads only with a query and someone signed in", () => {
    const q = goAuthQueries.sessions();
    expect(resourceActive(q, { isAuthenticated: true })).toBe(true);
    expect(resourceActive(q, { isAuthenticated: false })).toBe(false);
    expect(resourceActive(null, { isAuthenticated: true })).toBe(false);
  });

  test("a page and its total load as one", () => {
    const loading = { data: undefined, error: null, isLoading: true };
    expect(pagedState({ data: ["a"], error: null, isLoading: false }, loading)).toEqual({ data: ["a"], total: undefined, error: null, isLoading: true });
    const failed = new Error("x");
    expect(pagedState({ data: ["a"], error: null, isLoading: false }, { data: undefined, error: failed, isLoading: false }).error).toBe(failed);
  });

  test("uses the client's own loads", async () => {
    const { cache, m } = signedIn({ "GET /auth/me": json(200, ME), "GET /auth/sessions": json(200, { sessions: [], currentSessionId: "s1" }) });
    cache.subscribe(["sessions"], () => {});
    cache.ensure(goAuthQueries.sessions());
    await settle();
    expect(cache.snapshot(["sessions"]).data).toMatchObject({ currentSessionId: "s1" });
    expect(m.calls().map((r) => r.path)).toEqual(["/auth/sessions"]);
  });
});

describe("seed and prefetch", () => {
  function signedIn(routes: Parameters<typeof mockFetch>[0] = {}) {
    const m = mockFetch(routes);
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch, initialState: { user: { ...USER, hasPassword: true }, session: SESSION } });
    return { m, client, cache: new ResourceCache(client) };
  }

  test("seeded data is shown and not loaded again, until a write changes it", async () => {
    const { cache, client } = signedIn({ "POST /auth/2fa/enable": json(200, { message: "ok" }) });
    const load = vi.fn(async () => ({ sessions: ["fresh"] }));
    const query = { key: ["sessions"], load } satisfies Query<unknown>;
    const listener = vi.fn();
    cache.subscribe(query.key, listener);
    cache.seed(query.key, { sessions: ["seeded"] });
    expect(listener).toHaveBeenCalledTimes(1);
    expect(cache.snapshot(query.key)).toEqual({ data: { sessions: ["seeded"] }, error: null, isLoading: false });
    cache.ensure(query);
    await settle();
    expect(load).not.toHaveBeenCalled();
    await client.twoFactor.enable({ password: "pw" });
    await settle();
    expect(load).toHaveBeenCalledTimes(1);
    expect(cache.snapshot(query.key).data).toEqual({ sessions: ["fresh"] });
  });

  test("a seed is skipped while a load is in flight", async () => {
    const { cache } = signedIn();
    let release!: (value: unknown) => void;
    const query = { key: ["sessions"], load: () => new Promise((resolve) => (release = resolve)) } satisfies Query<unknown>;
    cache.subscribe(query.key, () => {});
    cache.ensure(query);
    cache.seed(query.key, "seeded");
    release("loaded");
    await settle();
    expect(cache.snapshot(query.key).data).toBe("loaded");
  });

  test("the generation changes on sign-in and sign-out", async () => {
    const { cache, client } = signedIn({ "POST /auth/logout": json(200, { step: "sign_in", message: "bye" }) });
    const before = cache.generation;
    await client.signOut();
    expect(cache.generation).toBe(before + 1);
  });

  test("prefetch loads pages with their counts, leaves failures out, and strips access checks", async () => {
    const access = { role: { id: "r1", orgId: "o1" }, isFullAccess: false, permissionKeys: ["projects.read"] };
    const { m, client } = signedIn({
      "GET /auth/orgs": json(200, { orgs: [{ id: "o1" }], limit: 100, offset: 0 }),
      "GET /auth/orgs/count": json(200, { count: 1 }),
      "GET /auth/orgs/o1/access": json(200, access),
      "GET /auth/orgs/o2/access": apiError(404, "org_member_not_found"),
    });
    const data = await prefetch(client, [goAuthQueries.orgs(), goAuthQueries.orgAccess("o1"), goAuthQueries.orgAccess("o2"), goAuthQueries.org(null)]);
    expect(data.map((entry) => entry.key)).toEqual([goAuthQueries.orgs().list.key, goAuthQueries.orgs().count.key, ["org", "o1", "access"]]);
    expect(data[0]!.data).toEqual([{ id: "o1" }]);
    expect(data[1]!.data).toBe(1);
    // Plain data: it survives JSON (and React Server Components props) unchanged.
    const sent = JSON.parse(JSON.stringify(data)) as typeof data;
    expect(sent).toEqual(data);
    expect(sent[2]).toEqual({ key: ["org", "o1", "access"], data: access, permissions: true });
    const restored = prefetchedValue(sent[2]!) as { can(key: string): boolean };
    expect(restored.can("projects.read")).toBe(true);
    expect(restored.can("projects.manage")).toBe(false);
    expect(prefetchedValue(sent[0]!)).toEqual([{ id: "o1" }]);
    expect(m.requests.some((r) => r.method !== "GET")).toBe(false);
  });
});

describe("access checks", () => {
  const access = { canAll: (keys: readonly string[]) => keys.every((k) => k === "a"), canAny: (keys: readonly string[]) => keys.includes("a"), canCall: () => true } as never;

  test("checkPermission: true, false, or undefined while loading; a failed load denies", () => {
    expect(checkPermission({ data: access, error: null }, "a")).toBe(true);
    expect(checkPermission({ data: access, error: null }, ["a", "b"])).toBe(false);
    expect(checkPermission({ data: access, error: null }, ["a", "b"], { any: true })).toBe(true);
    expect(checkPermission({ data: undefined, error: null }, "a")).toBeUndefined();
    expect(checkPermission({ data: undefined, error: new Error("x") }, "a")).toBe(false);
  });

  test("accessTargetOf picks the app or an org", () => {
    const client = createGoAuthClient({ baseUrl: "" });
    expect(accessTargetOf({ hasOrgId: false })).toEqual({ scope: "app" });
    expect(accessTargetOf({ orgId: "o1", hasOrgId: true })).toEqual({ scope: "org", orgId: "o1" });
    expect(accessTargetOf({ orgId: null, hasOrgId: true })).toEqual({ scope: "org", orgId: null });
    expect(accessTargetOf({ action: client.admin.users.ban, hasOrgId: false })).toEqual({ scope: "app" });
    expect(accessTargetOf({ action: client.orgs.update, orgId: "o1", hasOrgId: true })).toEqual({ scope: "org", orgId: "o1" });
    expect(() => accessTargetOf({ action: client.orgs.update, hasOrgId: false })).toThrow(/orgs.update checks an org permission; pass orgId/);
  });
});
