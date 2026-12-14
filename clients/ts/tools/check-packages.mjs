// Checks every package as npm will ship it: publint (package.json, exports,
// files) and Are the Types Wrong (types resolve under the module resolutions
// the packages support), both on the tarball `pnpm pack` makes, which has
// `workspace:` and `catalog:` versions replaced. Run after `pnpm build`.
// Also: the README links work on npmjs.com, which resolves no relative link.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const workspace = join(import.meta.dirname, "..");
const root = join(workspace, "packages");

/**
 * The script of a workspace dev dependency's bin, run with this Node.
 * @param {string} pkg
 * @param {string} name
 * @returns {string}
 */
function bin(pkg, name) {
  const manifest = join(workspace, "node_modules", pkg, "package.json");
  const bins = JSON.parse(readFileSync(manifest, "utf8")).bin;
  return join(dirname(manifest), typeof bins === "string" ? bins : bins[name]);
}

const out = mkdtempSync(join(tmpdir(), "go-auth-pack-"));
/** @type {(args: string[], cwd: string) => boolean} */
const run = (args, cwd) => spawnSync(process.execPath, args, { cwd, stdio: "inherit" }).status === 0;
// pnpm sets npm_execpath to itself: a JS file, or a native binary.
const pnpmPath = process.env.npm_execpath;
if (!pnpmPath) throw new Error("run this through pnpm: pnpm check:packages");
/** @type {(cwd: string) => boolean} */
const pack = (cwd) =>
  spawnSync(/\.[cm]?js$/.test(pnpmPath) ? process.execPath : pnpmPath, [...(/\.[cm]?js$/.test(pnpmPath) ? [pnpmPath] : []), "pack", "--pack-destination", out], {
    cwd,
    stdio: "inherit",
  }).status === 0;

/**
 * Links in a package README that only work inside the repository: npm shows
 * the README on its own, so every link must be absolute or a #fragment.
 * @param {string} dir
 * @returns {string[]}
 */
function relativeLinks(dir) {
  const readme = readFileSync(join(dir, "README.md"), "utf8");
  return [...readme.matchAll(/\]\(([^)\s]+)/g)]
    .map((m) => m[1] ?? "")
    .filter((href) => !/^(https?:|mailto:|#)/.test(href));
}

let ok = true;
try {
  for (const name of readdirSync(root)) {
    const dir = join(root, name);
    process.stdout.write(`\n== @go-auth/${name}\n`);
    const links = relativeLinks(dir);
    if (links.length) {
      process.stdout.write(`README.md has links that break on npmjs.com: ${links.join(", ")}\n`);
      ok = false;
    }
    if (!pack(dir)) {
      ok = false;
      continue;
    }
    const tarballName = readdirSync(out).find((f) => f.startsWith(`go-auth-${name}-`));
    if (!tarballName) throw new Error(`pnpm pack made no tarball for @go-auth/${name}`);
    const tarball = join(out, tarballName);
    ok = run([bin("publint", "publint"), "--strict", tarball], dir) && ok;
    // ESM only: CommonJS `require` is not supported, so skip its resolutions.
    ok = run([bin("@arethetypeswrong/cli", "attw"), tarball, "--profile", "esm-only", "--format", "table-flipped"], dir) && ok;
  }
} finally {
  rmSync(out, { recursive: true, force: true });
}
process.exitCode = ok ? 0 : 1;
