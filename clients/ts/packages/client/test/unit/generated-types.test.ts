import { expectTypeOf, test } from "vitest";
import {
  createGoAuthClient,
  type AppAccessOf,
  type AppLibraryPermissionKey,
  type OrgAccessOf,
  type OrgLibraryPermissionKey,
  type UserOf,
} from "../../src/index.js";
// Written by generate.test.ts from a backend with both permission scopes on.
import {
  goAuthConfig,
  type AppAccess,
  type AppPermissionKey,
  type OrgAccess,
  type OrgPermissionKey,
  type User,
} from "../fixtures/go-auth.config.js";

test("the generated module's types are the client's", () => {
  // Compile-time checks: `pnpm typecheck` fails if these stop holding.
  const _client = createGoAuthClient({ baseUrl: "", config: goAuthConfig });
  expectTypeOf<User>().toEqualTypeOf<UserOf<typeof _client>>();
  expectTypeOf<AppAccess>().toEqualTypeOf<AppAccessOf<typeof _client>>();
  expectTypeOf<OrgAccess>().toEqualTypeOf<OrgAccessOf<typeof _client>>();
  expectTypeOf<AppPermissionKey>().toEqualTypeOf<"reports.view" | AppLibraryPermissionKey>();
  expectTypeOf<OrgPermissionKey>().toEqualTypeOf<"projects.read" | "projects.manage" | "tasks.write" | OrgLibraryPermissionKey>();
});
