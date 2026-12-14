import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "vitest";
import { apiSurface } from "../../../../tools/api-surface.js";

/**
 * The public type surface as shipped (.d.ts). Any change to an exported type
 * shows up in this snapshot's diff, so breaking changes are deliberate:
 * review it, then update with `vitest -u`. Reads the other packages'
 * built types: run `pnpm build` first.
 */
test("public type surface", async () => {
  const { surface, errors } = apiSurface(join(dirname(fileURLToPath(import.meta.url)), "../.."));
  expect(errors).toEqual([]);
  await expect(surface).toMatchFileSnapshot("./__snapshots__/public-api.d.ts.snap");
}, 60_000);
