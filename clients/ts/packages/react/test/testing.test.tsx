// The user guide's testing example (docs-drafts/react.md, "Testing"), as a test: an app's component test with
// @go-auth/react/testing and nothing else.
import * as React from "react";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { createGoAuthClient, GoAuthProvider, useOrganizations } from "../src/index.js";
import { json, mockFetch, signedIn, testOrganization } from "../src/testing.js";

afterEach(cleanup);

function OrgSwitcher() {
  const orgs = useOrganizations();
  if (orgs.isLoading) return <p>loading</p>;
  return (
    <ul>
      {orgs.data?.map((org) => (
        <li key={org.id}>{org.name}</li>
      ))}
    </ul>
  );
}

test("a component test against the fake backend", async () => {
  const backend = mockFetch({
    routes: {
      "GET /auth/orgs": json(200, { orgs: [testOrganization()], limit: 100, offset: 0 }),
      "GET /auth/orgs/count": json(200, { count: 1 }),
    },
  });
  const goAuth = createGoAuthClient({ baseUrl: "", fetch: backend.fetch, crossTab: false });

  render(
    <GoAuthProvider client={goAuth} initialState={signedIn()}>
      <OrgSwitcher />
    </GoAuthProvider>,
  );
  expect(await screen.findByText("Acme")).toBeTruthy();
  expect(backend.calls().map((r) => `${r.method} ${r.path}`).sort()).toEqual(["GET /auth/orgs", "GET /auth/orgs/count"]);
  expect(backend.unmatched()).toEqual([]);
});
