/**
 * Keeps the SDK and go-auth's routes in lockstep, through the OpenAPI
 * document (openapi/openapi.json at the repository root) the endpoint tree
 * is generated from:
 *   1. every operation the SDK calls has an endpoint with the same method,
 *      path, feature and permission, and every endpoint is an operation,
 *   2. a bound endpoint sends one request to its route, with the query
 *      parameters and body properties the operation declares,
 *   3. a method of a turned-off feature rejects without a request,
 *   4. every client method is an endpoint or a known helper, and every
 *      endpoint is reachable from a client (or through another method).
 * Regenerate with `pnpm generate` after a go-auth change.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "vitest";
import { createGoAuthAdminClient } from "../../src/admin.js";
import { createCore } from "../../src/core.js";
import { bind } from "../../src/endpoints/bind.js";
import { endpointOf, declarationsOf, type AnyEndpoint } from "../../src/endpoints/endpoint.js";
import { ENDPOINTS, behaviorOf } from "../../src/endpoints/tree.js";
import { FEATURES } from "../../src/features.js";
import { createGoAuthClient, GoAuthFeatureDisabledError, isGoAuthError, type Feature } from "../../src/index.js";
import { apiError, json, type RecordedRequest } from "./mock.js";

interface Operation {
  operationId: string;
  parameters?: Array<{ $ref?: string; in?: string; name?: string }>;
  requestBody?: { content: Record<string, { schema: { $ref?: string; properties?: Record<string, unknown> } }> };
  "x-goauth-feature"?: string;
  "x-goauth-permission"?: { scope: string; key?: string; fallbackRole?: string };
}

const SPEC = JSON.parse(readFileSync(fileURLToPath(new URL("../../../../../../openapi/openapi.json", import.meta.url)), "utf8")) as {
  paths: Record<string, Record<string, Operation>>;
  components: { schemas: Record<string, { properties?: Record<string, unknown> }>; parameters: Record<string, { in: string; name: string }> };
};

/** Operations the browser reaches without the SDK: provider redirects and the CSRF bootstrap. */
const NOT_CALLED = new Set(["csrf.token", "oauth.callback", "oauth.callbackPost"]);

/** The document's feature names that differ from the SDK's. */
const FEATURE_NAMES: Record<string, Feature> = { emailRegistration: "registration", inviteSignup: "invites" };

/** Client members that send no request of their own. */
const HELPERS = new Set([
  "pending.verify",
  "pending.resend",
  "pending.cancel",
  "oauth.start",
  "oauth.link",
  "oauth.startInvite",
  "oauth.parseCallback",
  "oauth.handleCallback",
]);
const NOT_METHODS = new Set(["store", "events", "key", "features", "config", "request", "fetch", "validatePassword", "dispose"]);

interface SpecOperation {
  id: string;
  method: string;
  /** The path with every parameter as `{}`. */
  shape: string;
  query: string[];
  body: string[] | null;
  feature: Feature | undefined;
  /** As the SDK writes it: no `key` (a membership or full-access check) is `null`. */
  permission: { scope: string; key: string | null; fallbackRole?: string } | null;
}

const OPERATIONS: SpecOperation[] = Object.entries(SPEC.paths).flatMap(([path, methods]) =>
  Object.entries(methods).map(([method, op]) => {
    const params = (op.parameters ?? []).map((p) => (p.$ref ? SPEC.components.parameters[p.$ref.split("/").pop()!]! : p));
    const media = op.requestBody?.content["application/json"]?.schema;
    const schema = media?.$ref ? SPEC.components.schemas[media.$ref.split("/").pop()!] : media;
    const feature = op["x-goauth-feature"];
    const permission = op["x-goauth-permission"];
    return {
      id: op.operationId,
      method: method.toUpperCase(),
      shape: shapeOf(path),
      query: params.filter((p) => p.in === "query").map((p) => p.name!),
      body: op.requestBody ? Object.keys(schema?.properties ?? {}) : null,
      feature: feature === undefined ? undefined : (FEATURE_NAMES[feature] ?? (feature as Feature)),
      permission: permission ? { ...permission, key: permission.key ?? null } : null,
    };
  }),
);
const BY_ID = new Map(OPERATIONS.map((op) => [op.id, op]));

function shapeOf(path: string): string {
  return path.replace(/\{[^}]+\}/g, "{}");
}

function recorder() {
  const requests: RecordedRequest[] = [];
  const fetch = async (input: string, init: RequestInit) => {
    const url = new URL(input, "http://test.local");
    requests.push({
      method: init.method ?? "GET",
      url: input,
      path: url.pathname,
      search: url.searchParams,
      headers: new Headers(init.headers),
      body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
    });
    if (url.pathname === "/auth/csrf-token") return json(200, { token: "t" });
    return apiError(404, "route_not_found");
  };
  // Side traffic: the CSRF bootstrap.
  const sent = () => requests.filter((r) => r.path !== "/auth/csrf-token");
  return { fetch, sent };
}

/** An input with every key the endpoint can send. */
function fullInput(def: AnyEndpoint): Record<string, unknown> {
  const input: Record<string, unknown> = {};
  for (const [, param] of def.path.matchAll(/\{([^}]+)\}/g)) input[param!] = `p-${param}`;
  for (const key of def.query ?? []) input[key] = "q";
  for (const key of def.body ?? []) input[key] = "b";
  if (def.revision) input["revision"] = 7;
  return input;
}

/** Every callable member of a client, by dotted path. */
function methodsOf(obj: object, prefix = ""): Array<[string, (...args: unknown[]) => Promise<unknown>]> {
  const out: Array<[string, (...args: unknown[]) => Promise<unknown>]> = [];
  for (const [key, value] of Object.entries(obj)) {
    if (!prefix && NOT_METHODS.has(key)) continue;
    const path = prefix + key;
    if (typeof value === "function") out.push([path, value as (...args: unknown[]) => Promise<unknown>]);
    else if (value && typeof value === "object") out.push(...methodsOf(value, `${path}.`));
  }
  return out;
}

const sorted = (keys: Iterable<string>) => [...new Set(keys)].sort();
const ENDPOINT_LIST = [...ENDPOINTS.values()];

describe("SDK endpoints ↔ OpenAPI operations", () => {
  test("every operation the SDK calls has an endpoint, and every endpoint is an operation", () => {
    expect(OPERATIONS.filter((op) => !NOT_CALLED.has(op.id) && !ENDPOINTS.has(op.id)).map((op) => op.id)).toEqual([]);
    expect(ENDPOINT_LIST.filter((def) => !BY_ID.has(def.name)).map((def) => def.name)).toEqual([]);
  });

  test.each(ENDPOINT_LIST.map((def) => [def.name, def] as const))("%s", async (name, def) => {
    const op = BY_ID.get(name)!;
    expect(def.method, "method").toBe(op.method);
    expect(shapeOf(def.path), "path").toBe(op.shape);
    expect(def.feature, "feature").toBe(op.feature);
    expect(def.permission ?? null, "permission").toEqual(op.permission);

    // The bound endpoint, without its behavior, sends exactly what the operation declares.
    const { fetch, sent } = recorder();
    const core = createCore({ baseUrl: "", fetch }, name.startsWith("admin.") ? "admin" : "app");
    const err = await bind(core.ctx, def, undefined)(fullInput(def)).then(
      () => undefined,
      (e: unknown) => e,
    );
    core.dispose();
    expect(isGoAuthError(err), "rejects with the mock's GoAuthError").toBe(true);
    expect(sent(), "exactly one request").toHaveLength(1);
    const req = sent()[0]!;
    expect(req.method).toBe(op.method);
    expect(shapeOf(req.path.replace(/\/p-[^/]+/g, "/{}"))).toBe(op.shape);
    expect(sorted(req.search.keys()), "query parameters").toEqual(sorted(op.query));
    if (op.body === null) expect(req.body, "no body").toBeUndefined();
    else expect(sorted(Object.keys((req.body ?? {}) as object)), "body properties").toEqual(sorted(op.body));
    if (def.revision) expect(req.headers.get("If-Match")).toBe('"7"');
    if (name.startsWith("admin.")) expect(req.headers.get("X-GoAuth-Session")).toBe("admin");
  });

  test("a method of a turned-off feature rejects without a request", async () => {
    const { fetch, sent } = recorder();
    const features = Object.fromEntries(FEATURES.map((f) => [f, false]));
    const client = createGoAuthClient({ baseUrl: "", fetch, features });
    const admin = createGoAuthAdminClient({ baseUrl: "", fetch, features });
    for (const [path, fn] of [...methodsOf(client), ...methodsOf(admin)]) {
      const def = endpointOf(fn);
      if (!def?.feature || HELPERS.has(path)) continue;
      // A method over two routes is on while either route is.
      const feature = declarationsOf(fn).every((d) => d.feature) ? def.feature : undefined;
      if (!feature) continue;
      const err = await fn({}).then(
        () => undefined,
        (e: unknown) => e,
      );
      expect(err, path).toBeInstanceOf(GoAuthFeatureDisabledError);
    }
    expect(sent()).toEqual([]);
    client.dispose();
    admin.dispose();
  });

  test("every client method is an endpoint or a known helper", () => {
    const { fetch } = recorder();
    const client = createGoAuthClient({ baseUrl: "", fetch });
    const admin = createGoAuthAdminClient({ baseUrl: "", fetch });
    const untagged = [...methodsOf(client), ...methodsOf(admin).map(([p, f]) => [`admin:${p}`, f] as const)]
      .filter(([path, fn]) => !endpointOf(fn) && !HELPERS.has(path.replace(/^admin:/, "")))
      .map(([path]) => path);
    expect(untagged).toEqual([]);
  });

  test("every endpoint is reachable from a client, directly or through another method", () => {
    const { fetch } = recorder();
    const methods = [
      ...methodsOf(createGoAuthClient({ baseUrl: "", fetch })),
      ...methodsOf(createGoAuthAdminClient({ baseUrl: "", fetch })),
    ].map(([, fn]) => fn);
    const reached = new Set(methods.flatMap((fn) => declarationsOf(fn).map((d) => d.name)));
    expect(ENDPOINT_LIST.filter((def) => !reached.has(def.name)).map((d) => d.name)).toEqual([]);
  });

  test("the behavior table names only endpoints, and every write says what it changes", () => {
    for (const def of ENDPOINT_LIST) {
      const changes = behaviorOf(def.name)?.changes;
      if (def.method !== "GET") expect(changes, `${def.name} declares changes`).toBeDefined();
    }
  });
});
