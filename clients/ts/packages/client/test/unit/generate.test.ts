import { execFileSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "vitest";
import { DescribeInputError, describeToConfig, parseArgs, renderConfig } from "../../src/cli/generate.js";
import { detectImportFrom } from "../../src/cli/run.js";

const here = dirname(fileURLToPath(import.meta.url));
// Real `go run ./cmd/describe` output from the Teamboard example backend.
const fixturePath = join(here, "../fixtures/describe-teamboard.json");
const teamboard = JSON.parse(readFileSync(fixturePath, "utf8")) as Record<string, unknown>;

describe("describeToConfig", () => {
  test("maps the description to features, sign-in policy and permissions", () => {
    expect(describeToConfig(teamboard)).toEqual({
      features: {
        registration: true,
        invites: true,
        oauth: false,
        organizations: true,
        emailChange: false,
        appPermissions: false,
        appPermissionManagement: false,
        orgPermissions: true,
        orgPermissionManagement: true,
      },
      authentication: {
        emailPassword: true,
        oauth: false,
        oauthProviders: [],
        publicRegistration: true,
        inviteSignup: true,
        requireEmailVerification: true,
        requireEmail2FA: false,
        passwordPolicy: { minLength: 8, maxLength: 128, requireLetter: true, requireUppercase: false, requireDigit: true, requireSpecial: false },
      },
      cookies: {
        session: "goauth_session",
        refresh: "goauth_refresh",
        adminSession: "goauth_admin_session",
        adminRefresh: "goauth_admin_refresh",
        csrf: "_csrf",
        adminCsrf: "_goauth_admin_csrf",
      },
      appPermissions: [],
      orgPermissions: [
        { key: "projects.read", name: "Read projects", description: "See the team's projects and tasks", defaultFor: ["org:admin", "org:member"] },
        { key: "projects.manage", name: "Manage projects", description: "Create, rename and delete projects", defaultFor: ["org:admin"] },
        { key: "tasks.write", name: "Edit tasks", description: "Create, move and delete tasks", defaultFor: ["org:admin", "org:member"] },
      ],
    });
  });

  test("keeps nothing but the client-safe fields", () => {
    const out = JSON.stringify(describeToConfig(teamboard));
    for (const dropped of ["_2fa_challenge", "sameSite", "sqlite3", "localhost:3000", "720h", "rateLimit", "trustedIps", "/admin/"]) {
      expect(out).not.toContain(dropped);
    }
  });

  test("OAuth needs registered providers and the sign-in method", () => {
    const withProviders = structuredClone(teamboard) as any;
    withProviders.capabilities.oauth = true;
    withProviders.capabilities.oauthProviders = ["github", "google"];
    // Providers registered but the OAuth sign-in method is off.
    expect(describeToConfig(withProviders).features.oauth).toBe(false);
    expect(describeToConfig(withProviders).authentication.oauthProviders).toEqual([]);
    withProviders.authentication.oauth = true;
    const config = describeToConfig(withProviders);
    expect(config.features.oauth).toBe(true);
    expect(config.authentication.oauthProviders).toEqual(["github", "google"]);
  });

  test("omits the password policy a pre-v0.5.8 backend does not report", () => {
    const old = structuredClone(teamboard) as any;
    delete old.authentication.passwordPolicy;
    expect(describeToConfig(old).authentication).not.toHaveProperty("passwordPolicy");
    const broken = structuredClone(teamboard) as any;
    broken.authentication.passwordPolicy.minLength = "8";
    expect(() => describeToConfig(broken)).toThrow("authentication.passwordPolicy.minLength is missing or not an integer");
  });

  test("reports renamed cookies and rejects missing ones", () => {
    const renamed = structuredClone(teamboard) as any;
    renamed.browser.cookies.name = "app_sid";
    expect(describeToConfig(renamed).cookies?.session).toBe("app_sid");
    delete renamed.browser.cookies.adminRefreshName;
    expect(() => describeToConfig(renamed)).toThrow("browser.cookies.adminRefreshName is missing or not a string");
  });

  test("omits the CSRF cookie names a pre-v0.5.8 backend does not report", () => {
    const old = structuredClone(teamboard) as any;
    delete old.browser.cookies.csrfName;
    delete old.browser.cookies.adminCsrfName;
    expect(describeToConfig(old).cookies).not.toHaveProperty("csrf");
    expect(describeToConfig(old).cookies).not.toHaveProperty("adminCsrf");
    const half = structuredClone(teamboard) as any;
    delete half.browser.cookies.adminCsrfName;
    expect(() => describeToConfig(half)).toThrow("browser.cookies.adminCsrfName is missing or not a string");
  });

  test("rejects a services-only backend and malformed input", () => {
    expect(() => describeToConfig({ ...teamboard, browser: undefined })).toThrow(/TransportBrowser/);
    expect(() => describeToConfig([])).toThrow(DescribeInputError);
    const missing = structuredClone(teamboard) as any;
    delete missing.capabilities.organizations;
    expect(() => describeToConfig(missing)).toThrow("capabilities.organizations is missing or not a boolean");
  });
});

describe("renderConfig", () => {
  test("writes a typed module", () => {
    const source = renderConfig(describeToConfig(teamboard));
    expect(source).toContain('import type { CurrentUser, GoAuthConfig, OrgAccessSnapshot, OrgPermissionKeyOf, UserFor } from "@go-auth/client";');
    expect(source).toContain("export const goAuthConfig = {");
    expect(source).toContain("} as const satisfies GoAuthConfig;\n");
    expect(source).toMatch(/;\n$/);
  });

  test("imports from the package that ships the CLI", () => {
    expect(renderConfig(describeToConfig(teamboard), "@go-auth/react")).toMatch(/^import type \{ [^}]*\bGoAuthConfig\b[^}]*\} from "@go-auth\/react";$/m);
  });

  test("exports the app's types for the permission scopes that are on", () => {
    // Teamboard: org permissions on, app permissions off.
    const source = renderConfig(describeToConfig(teamboard));
    expect(source).toContain("export type User = ");
    expect(source).toContain("export type OrgPermissionKey = ");
    expect(source).toContain("export type OrgAccess = ");
    expect(source).not.toContain("AppAccess");
    expect(source).not.toContain("AppPermissionKey");

    const none = structuredClone(teamboard) as any;
    none.capabilities.orgPermissions = false;
    const bare = renderConfig(describeToConfig(none));
    expect(bare).toContain("export type User = ");
    expect(bare).not.toContain("OrgAccess");
    expect(bare).toContain('import type { CurrentUser, GoAuthConfig, UserFor } from "@go-auth/client";');
  });

  // The module test/unit/generated-types.test.ts type-checks: both scopes on,
  // importing the SDK from source. Rewritten when the renderer changes.
  test("renders the type-checked fixture", async () => {
    await expect(renderConfig(describeToConfig(bothScopes()), "../../src/index.js")).toMatchFileSnapshot("../fixtures/go-auth.config.ts");
  });
});

/** Teamboard with app permissions on and one declared app permission. */
function bothScopes(): Record<string, unknown> {
  const d = structuredClone(teamboard) as any;
  d.capabilities.appPermissions = true;
  d.appPermissions.enabled = true;
  d.appPermissions.permissions = [{ key: "reports.view", name: "View reports", description: "", defaultFor: ["app:user"] }];
  return d;
}

describe("parseArgs", () => {
  test("accepts the documented flags", () => {
    expect(parseArgs(["generate", "--from", "d.json", "--out", "c.ts", "--check"])).toEqual({ from: "d.json", out: "c.ts", check: true });
    expect(parseArgs(["generate", "--import", "@go-auth/react"])).toEqual({ importFrom: "@go-auth/react", check: false });
    expect(parseArgs([])).toBe("help");
    expect(parseArgs(["generate", "--help"])).toBe("help");
  });

  test("rejects unknown input", () => {
    expect(() => parseArgs(["build"])).toThrow(/unknown command/);
    expect(() => parseArgs(["generate", "--outt", "x"])).toThrow(/unknown flag/);
    expect(() => parseArgs(["generate", "--out"])).toThrow(/needs a file path/);
    expect(() => parseArgs(["generate", "--check"])).toThrow(/--check needs --out/);
    expect(() => parseArgs(["generate", "--import"])).toThrow(/needs a package name/);
  });
});

/** A temporary app whose package.json depends on `deps`. */
function appWith(deps: Record<string, string>, devDeps: Record<string, string> = {}): string {
  const dir = mkdtempSync(join(tmpdir(), "go-auth-app-"));
  writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: deps, devDependencies: devDeps }));
  return dir;
}

describe("detectImportFrom", () => {
  test("picks the most specific @go-auth package the app depends on", () => {
    expect(detectImportFrom(appWith({ "@go-auth/client": "1", "@go-auth/react": "1" }))).toBe("@go-auth/react");
    expect(detectImportFrom(appWith({ "@go-auth/react": "1", "@go-auth/nextjs": "1" }))).toBe("@go-auth/nextjs");
    expect(detectImportFrom(appWith({}, { "@go-auth/ssr": "1" }))).toBe("@go-auth/ssr");
  });

  test("reads the nearest package.json, from a subdirectory too", () => {
    const app = appWith({ "@go-auth/react": "1" });
    const nested = join(app, "src", "lib");
    mkdirSync(nested, { recursive: true });
    expect(detectImportFrom(nested)).toBe("@go-auth/react");
    // The nearest manifest wins even when it names no @go-auth package.
    writeFileSync(join(app, "src", "package.json"), "{}");
    expect(detectImportFrom(nested)).toBeUndefined();
  });
});

// The built bin, end to end. `pnpm build` must have run (CI builds before testing).
describe.runIf(existsBuilt())("go-auth bin", () => {
  const bin = join(here, "../../dist/cli/main.js");

  test("generates, then --check passes until the backend changes", () => {
    const dir = mkdtempSync(join(tmpdir(), "go-auth-"));
    const out = join(dir, "go-auth.config.ts");
    execFileSync(process.execPath, [bin, "generate", "--out", out], { input: JSON.stringify(teamboard) });
    expect(readFileSync(out, "utf8")).toBe(renderConfig(describeToConfig(teamboard)));

    const fresh = spawnSync(process.execPath, [bin, "generate", "--from", fixturePath, "--out", out, "--check"]);
    expect(fresh.status).toBe(0);

    const changed = structuredClone(teamboard) as any;
    changed.capabilities.emailChange = true;
    const changedPath = join(dir, "changed.json");
    writeFileSync(changedPath, JSON.stringify(changed));
    const stale = spawnSync(process.execPath, [bin, "generate", "--from", changedPath, "--out", out, "--check"], { encoding: "utf8" });
    expect(stale.status).toBe(1);
    expect(stale.stderr).toContain("out of date");
  });

  // `go run ./cmd/describe | go-auth generate`: the description arrives after
  // the bin started reading. A shell pipe reproduces it on Linux, where the
  // bin used to fail with EAGAIN; elsewhere the input is written late.
  test("waits for a slow producer on stdin", async () => {
    const dir = mkdtempSync(join(tmpdir(), "go-auth-"));
    const out = join(dir, "go-auth.config.ts");
    let generate: ChildProcess;
    if (process.platform !== "win32") {
      const pipeline = '(sleep 0.5; cat "$1") | "$2" "$3" generate --out "$4"';
      generate = spawn("sh", ["-c", pipeline, "sh", fixturePath, process.execPath, bin, out], { stdio: ["ignore", "ignore", "pipe"] });
    } else {
      generate = spawn(process.execPath, [bin, "generate", "--out", out], { stdio: ["pipe", "ignore", "pipe"] });
      setTimeout(() => generate.stdin!.end(JSON.stringify(teamboard)), 500);
    }
    let stderr = "";
    generate.stderr!.on("data", (chunk) => (stderr += chunk));
    const status = await new Promise<number | null>((resolve) => generate.on("close", resolve));
    expect(status, stderr).toBe(0);
    expect(readFileSync(out, "utf8")).toBe(renderConfig(describeToConfig(JSON.parse(readFileSync(fixturePath, "utf8")))));
  });

  test("--import picks the package the module imports from", () => {
    const res = spawnSync(process.execPath, [bin, "generate", "--from", fixturePath, "--import", "@go-auth/react"], { encoding: "utf8" });
    expect(res.status).toBe(0);
    expect(res.stdout).toContain('from "@go-auth/react";');
  });

  test("imports from the app's own @go-auth package, whichever bin runs", () => {
    const cwd = appWith({ "@go-auth/nextjs": "1" });
    const res = spawnSync(process.execPath, [bin, "generate", "--from", fixturePath], { encoding: "utf8", cwd });
    expect(res.status).toBe(0);
    expect(res.stdout).toContain('from "@go-auth/nextjs";');
  });

  test("reports bad input without a stack trace", () => {
    const res = spawnSync(process.execPath, [bin, "generate"], { input: "not json", encoding: "utf8" });
    expect(res.status).toBe(2);
    expect(res.stderr).toMatch(/^go-auth: the input is not JSON/);
  });
});

function existsBuilt(): boolean {
  try {
    readFileSync(join(here, "../../dist/cli/main.js"));
    return true;
  } catch {
    return false;
  }
}
