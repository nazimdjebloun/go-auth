import { defineConfig } from "vitest/config";

/**
 * Every package's tests from the workspace root, as projects: `unit:<package>`
 * and `contract:<package>` (against `pnpm testserver`). `pnpm test` runs the
 * unit projects, `pnpm test:contract` the contract ones.
 */
const project = (name: string, kind: "unit" | "contract", include: string[], exclude: string[] = []) => ({
  extends: `./packages/${name}/vitest.config.ts`,
  test: { name: `${kind}:${name}`, root: `./packages/${name}`, include, exclude },
});

export default defineConfig({
  test: {
    projects: [
      project("client", "unit", ["test/unit/**/*.test.ts"]),
      project("react", "unit", ["test/**/*.test.{ts,tsx}"]),
      project("ssr", "unit", ["test/unit/**/*.test.ts"]),
      project("nextjs", "unit", ["test/**/*.test.{ts,tsx}"]),
      project("client", "contract", ["test/contract/**/*.test.ts"]),
      project("ssr", "contract", ["test/contract/**/*.test.ts"]),
    ],
  },
});
