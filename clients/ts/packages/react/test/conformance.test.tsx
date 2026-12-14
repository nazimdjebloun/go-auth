// @go-auth/react against the binding conformance checks every framework
// package must pass (@go-auth/client/testing's resourceConformance).
import * as React from "react";
import { act, cleanup, render } from "@testing-library/react";
import { renderToString } from "react-dom/server";
import { afterEach, describe, test } from "vitest";
import type { Query, ResourceState } from "@go-auth/client/resources";
import { createGoAuthClient, GoAuthProvider, type AnyClient } from "../src/index.js";
import { useResource } from "../src/resource.js";
import { resourceConformance, type ResourceAdapter } from "../src/testing.js";

afterEach(cleanup);

function View({ query, onState }: { query: Query<unknown>; onState: (state: ResourceState<unknown>) => void }) {
  onState(useResource(query));
  return null;
}

const react: ResourceAdapter = {
  createClient: (options) => createGoAuthClient({ ...options, crossTab: false, revalidateOnFocus: false }),
  async mount(client, query) {
    let state: ResourceState<unknown> | undefined;
    let view!: ReturnType<typeof render>;
    await act(async () => {
      view = render(
        <GoAuthProvider client={client as AnyClient}>
          <View query={query} onState={(s) => (state = s)} />
        </GoAuthProvider>,
      );
    });
    return { read: () => state!, unmount: () => view.unmount() };
  },
  renderOnServer(client, initialState, query) {
    let state: ResourceState<unknown> | undefined;
    renderToString(
      <GoAuthProvider client={client as AnyClient} initialState={initialState}>
        <View query={query} onState={(s) => (state = s)} />
      </GoAuthProvider>,
    );
    return state!;
  },
  flush: () =>
    act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    }),
};

describe("resource binding conformance", () => {
  for (const check of resourceConformance(react)) test(check.name, check.run);
});
