import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "vitest";

const SRC = join(import.meta.dirname, "..", "src");

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return sources(path);
    return /\.tsx?$/.test(entry.name) ? [path] : [];
  });
}

// Next.js swaps `next/navigation` for a per-route-type build, and matches only
// the bare specifier. Under Turbopack, `next/navigation.js` reaches the plain
// file, whose app-router context a route handler bundle does not have: every
// route handler that imports `@go-auth/nextjs/server` then fails to compile.
// Only Turbopack shows the failure, so this test guards the specifier instead.
test("imports next/navigation by its bare specifier", () => {
  const offenders = sources(SRC).filter((file) =>
    /from\s+["']next\/navigation\.js["']/.test(readFileSync(file, "utf8")),
  );
  expect(offenders).toEqual([]);
});
