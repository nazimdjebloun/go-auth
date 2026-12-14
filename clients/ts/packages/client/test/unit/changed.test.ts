import { describe, expect, test } from "vitest";
import { createGoAuthClient, type ChangedEvent } from "../../src/index.js";
import { bind } from "../../src/endpoints/bind.js";
import type { AnyEndpoint } from "../../src/endpoints/endpoint.js";
import { Transport } from "../../src/transport/index.js";
import { apiError, json, mockFetch } from "./mock.js";

const ORG = { id: "o1", name: "Acme", slug: "acme", memberCount: 1, ownerCount: 1 };

describe("changed event", () => {
  test("fires after a successful write with the method name and input", async () => {
    const m = mockFetch({
      "POST /auth/orgs": json(201, ORG),
      "DELETE /auth/orgs/o1/members/u2": json(200, { message: "removed" }),
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const seen: ChangedEvent[] = [];
    client.events.on("changed", (e) => seen.push(e));
    await client.orgs.create({ name: "Acme", slug: "acme" });
    await client.orgs.members.remove({ orgId: "o1", userId: "u2" });
    expect(seen).toEqual([
      { endpoint: "orgs.create", input: { name: "Acme", slug: "acme" } },
      { endpoint: "orgs.members.remove", input: { orgId: "o1", userId: "u2" } },
    ]);
  });

  test("does not fire for reads or failed writes", async () => {
    const m = mockFetch({
      "GET /auth/orgs": json(200, { orgs: [], limit: 20, offset: 0 }),
      "POST /auth/orgs": apiError(409, "org_slug_exists"),
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const seen: ChangedEvent[] = [];
    const off = client.events.on("changed", (e) => seen.push(e));
    await client.orgs.list();
    await client.orgs.create({ name: "Acme", slug: "acme" }).catch(() => {});
    off();
    expect(seen).toEqual([]);
  });

  test("a stale revision fires it too: the data changed elsewhere", async () => {
    const m = mockFetch({ "DELETE /auth/orgs/o1/authorization/roles/r1": apiError(412, "revision_mismatch") });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const seen: ChangedEvent[] = [];
    client.events.on("changed", (e) => seen.push(e));
    await client.orgs.roles.delete({ role: { orgId: "o1", id: "r1", revision: 2 } }).catch(() => {});
    expect(seen.map((e) => [e.endpoint, e.input["orgId"]])).toEqual([["orgs.roles.delete", "o1"]]);
  });

  test("request() does not fire it: your own routes' data is yours to manage", async () => {
    const m = mockFetch({ "POST /projects": json(201, { id: "p1" }) });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const seen: ChangedEvent[] = [];
    client.events.on("changed", (e) => seen.push(e));
    await client.request({ method: "POST", path: "/projects", body: { name: "A" } });
    expect(seen).toEqual([]);
  });

  test("a merged role write reports the endpoint it called", async () => {
    const m = mockFetch({
      "PATCH /auth/orgs/o1/members/u2/role": json(200, { message: "Role updated" }),
      "PUT /auth/orgs/o1/authorization/members/u2/role": json(200, { role: {}, assignmentRevision: 2 }),
    });
    const client = createGoAuthClient({ baseUrl: "", fetch: m.fetch });
    const seen: ChangedEvent[] = [];
    client.events.on("changed", (e) => seen.push(e));
    const member = { orgId: "o1", userId: "u2", orgRoleAssignmentRevision: 1 };
    await client.orgs.members.setRole({ member, role: "admin" });
    await client.orgs.members.setRole({ member, role: { orgId: "o1", id: "r1", revision: 4 } });
    expect(seen.map((e) => [e.endpoint, e.input["orgId"]])).toEqual([
      ["orgs.members.setFixedRole", "o1"],
      ["orgs.members.setRole", "o1"],
    ]);
    const [patch, put] = m.calls();
    expect(patch!.body).toEqual({ role: "admin" });
    expect(put!.body).toEqual({ roleId: "r1", expectedRoleRevision: 4, expectedAssignmentRevision: 1 });
  });

  test("fires even when applying a successful write's answer fails: the write happened", async () => {
    const m = mockFetch({ "POST /things": json(200, { id: "t1" }) });
    const transport = new Transport({ baseUrl: "", fetch: m.fetch });
    const seen: ChangedEvent[] = [];
    transport.events.on("changed", (e: ChangedEvent) => seen.push(e));
    const def: AnyEndpoint = {
      name: "things.create", method: "POST", path: "/things", auth: "session", feature: undefined, permission: undefined,
      query: undefined, body: ["name"], revision: false, list: undefined,
    };
    const create = bind({ transport, fx: {} as never }, def, {
      map: () => {
        throw new Error("unexpected answer");
      },
      changes: "none",
    });
    await expect(create({ name: "A" })).rejects.toThrow("unexpected answer");
    expect(seen).toEqual([{ endpoint: "things.create", input: { name: "A" } }]);
  });
});
