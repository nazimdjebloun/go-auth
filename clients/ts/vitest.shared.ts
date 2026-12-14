import { defineConfig } from "vitest/config";

/**
 * Resolve the workspace's `@go-auth/*` packages to their TypeScript source
 * (the `@go-auth/source` export condition), so tests need no build. The
 * other conditions are Vite's defaults, which setting conditions replaces.
 */
const SOURCE = "@go-auth/source";

export const shared = defineConfig({
  resolve: { conditions: [SOURCE, "module", "browser", "development|production"] },
  ssr: { resolve: { conditions: [SOURCE, "module", "node", "development|production"] } },
  test: {
    pool: "threads",
    // Keep the machine responsive: unit tests are fast and need few workers.
    maxWorkers: 2,
    testTimeout: 20_000,
  },
});
