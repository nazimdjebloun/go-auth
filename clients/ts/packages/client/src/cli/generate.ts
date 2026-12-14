import type { GoAuthConfig, GoAuthCookieNames, PasswordPolicy, PermissionDeclaration } from "../config.js";

/** Thrown when the input is not the JSON of go-auth's `Config.Describe()`. */
export class DescribeInputError extends Error {
  override name = "DescribeInputError";
}

type Json = Record<string, unknown>;

function object(value: unknown, path: string): Json {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new DescribeInputError(`${path} is missing or not an object`);
  }
  return value as Json;
}

function bool(parent: Json, key: string, path: string): boolean {
  const value = parent[key];
  if (typeof value !== "boolean") throw new DescribeInputError(`${path}.${key} is missing or not a boolean`);
  return value;
}

function int(parent: Json, key: string, path: string): number {
  const value = parent[key];
  if (typeof value !== "number" || !Number.isInteger(value)) throw new DescribeInputError(`${path}.${key} is missing or not an integer`);
  return value;
}

function text(parent: Json, key: string, path: string): string {
  const value = parent[key];
  if (typeof value !== "string" || value === "") throw new DescribeInputError(`${path}.${key} is missing or not a string`);
  return value;
}

/** `authentication.passwordPolicy`, which go-auth releases before v0.5.8 do not report. */
function passwordPolicy(auth: Json): PasswordPolicy | undefined {
  if (auth["passwordPolicy"] === undefined || auth["passwordPolicy"] === null) return undefined;
  const path = "authentication.passwordPolicy";
  const p = object(auth["passwordPolicy"], path);
  return {
    minLength: int(p, "minLength", path),
    maxLength: int(p, "maxLength", path),
    requireLetter: bool(p, "requireLetter", path),
    requireUppercase: bool(p, "requireUppercase", path),
    requireDigit: bool(p, "requireDigit", path),
    requireSpecial: bool(p, "requireSpecial", path),
  };
}

function cookieNames(browser: Json): GoAuthCookieNames {
  const path = "browser.cookies";
  const c = object(browser["cookies"], path);
  const names: GoAuthCookieNames = {
    session: text(c, "name", path),
    refresh: text(c, "refreshName", path),
    adminSession: text(c, "adminName", path),
    adminRefresh: text(c, "adminRefreshName", path),
  };
  // Reported since v0.5.8; an older backend leaves them out.
  if (c["csrfName"] === undefined && c["adminCsrfName"] === undefined) return names;
  return { ...names, csrf: text(c, "csrfName", path), adminCsrf: text(c, "adminCsrfName", path) };
}

function strings(value: unknown, path: string): string[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value) || value.some((v) => typeof v !== "string")) {
    throw new DescribeInputError(`${path} is not a list of strings`);
  }
  return [...(value as string[])];
}

function permissions(section: Json, path: string): PermissionDeclaration[] {
  const list = section["permissions"];
  if (list === undefined || list === null) return [];
  if (!Array.isArray(list)) throw new DescribeInputError(`${path}.permissions is not a list`);
  return list.map((entry, i) => {
    const p = object(entry, `${path}.permissions[${i}]`);
    if (typeof p["key"] !== "string" || p["key"] === "") {
      throw new DescribeInputError(`${path}.permissions[${i}].key is missing`);
    }
    return {
      key: p["key"],
      name: typeof p["name"] === "string" ? p["name"] : "",
      description: typeof p["description"] === "string" ? p["description"] : "",
      defaultFor: strings(p["defaultFor"], `${path}.permissions[${i}].defaultFor`),
    };
  });
}

/**
 * Keeps the client-safe part of a `Config.Describe()` report: which features
 * the browser API serves, the sign-in and password policy, OAuth provider
 * names, cookie names and the declared permissions. Everything else
 * (database, proxy, Redis, rate limits, session lifetimes, cookie domain and
 * flags, origins) is dropped.
 */
export function describeToConfig(input: unknown): GoAuthConfig {
  const d = object(input, "description");
  if (d["browser"] === null || d["browser"] === undefined) {
    throw new DescribeInputError(
      "the backend has no browser HTTP API (TransportServices); the TypeScript client needs TransportBrowser",
    );
  }
  const browser = object(d["browser"], "browser");
  const auth = object(d["authentication"], "authentication");
  const caps = object(d["capabilities"], "capabilities");
  const app = object(d["appPermissions"], "appPermissions");
  const org = object(d["orgPermissions"], "orgPermissions");

  const oauth = bool(caps, "oauth", "capabilities") && bool(auth, "oauth", "authentication");
  const policy = passwordPolicy(auth);
  return {
    features: {
      registration: bool(auth, "emailPasswordRegistration", "authentication"),
      invites: bool(auth, "inviteSignup", "authentication"),
      oauth,
      organizations: bool(caps, "organizations", "capabilities"),
      emailChange: bool(caps, "emailChange", "capabilities"),
      appPermissions: bool(caps, "appPermissions", "capabilities"),
      appPermissionManagement: bool(caps, "appPermissionManagementHttp", "capabilities"),
      orgPermissions: bool(caps, "orgPermissions", "capabilities"),
      orgPermissionManagement: bool(caps, "orgPermissionManagementHttp", "capabilities"),
    },
    authentication: {
      emailPassword: bool(auth, "emailPassword", "authentication"),
      oauth,
      oauthProviders: oauth ? strings(caps["oauthProviders"], "capabilities.oauthProviders") : [],
      publicRegistration: bool(auth, "publicRegistration", "authentication"),
      inviteSignup: bool(auth, "inviteSignup", "authentication"),
      requireEmailVerification: bool(auth, "requireEmailVerification", "authentication"),
      requireEmail2FA: bool(auth, "requireEmail2FA", "authentication"),
      ...(policy ? { passwordPolicy: policy } : {}),
    },
    cookies: cookieNames(browser),
    appPermissions: permissions(app, "appPermissions"),
    orgPermissions: permissions(org, "orgPermissions"),
  };
}

/**
 * Renders the generated TypeScript module for a config: the `goAuthConfig`
 * object, plus the app's types derived from it (the signed-in user, and the
 * permission keys and access snapshots of each permission scope the backend
 * has on), so app code names them without spelling out the SDK's generics.
 * A scope that is off exports no types, so code that uses them stops
 * compiling when the backend turns it off.
 */
export function renderConfig(config: GoAuthConfig, importFrom = "@go-auth/client"): string {
  const app = config.features.appPermissions;
  const org = config.features.orgPermissions;
  const imports = [
    ...(app ? ["AppAccessSnapshot", "AppPermissionKeyOf"] : []),
    "CurrentUser",
    "GoAuthConfig",
    ...(org ? ["OrgAccessSnapshot", "OrgPermissionKeyOf"] : []),
    "UserFor",
  ];
  return [
    "// Generated by `go-auth generate` from the backend's Config.Describe().",
    "// Do not edit: regenerate after changing the Go auth configuration.",
    `import type { ${imports.join(", ")} } from ${JSON.stringify(importFrom)};`,
    "",
    `export const goAuthConfig = ${JSON.stringify(config, null, 2)} as const satisfies GoAuthConfig;`,
    "",
    "/** The signed-in user, as the session (`getSession`, `useUser`, `requireSession`) has it. */",
    'export type User = CurrentUser<UserFor<(typeof goAuthConfig)["features"]>>;',
    ...(app
      ? [
          "",
          "/** App permission keys: the declared ones and go-auth's built-ins. */",
          "export type AppPermissionKey = AppPermissionKeyOf<typeof goAuthConfig>;",
          "/** The signed-in user's app role and permissions (`access.get()`), with `can()`. */",
          "export type AppAccess = AppAccessSnapshot<AppPermissionKey>;",
        ]
      : []),
    ...(org
      ? [
          "",
          "/** Org permission keys: the declared ones and go-auth's built-ins. */",
          "export type OrgPermissionKey = OrgPermissionKeyOf<typeof goAuthConfig>;",
          "/** The signed-in user's role and permissions in one organization (`orgs.getAccess()`), with `can()`. */",
          "export type OrgAccess = OrgAccessSnapshot<OrgPermissionKey>;",
        ]
      : []),
    "",
  ].join("\n");
}

export const USAGE = `Usage: go-auth generate [--from <file>] [--out <file>] [--import <package>] [--check]

Reads the JSON of go-auth's Config.Describe() (stdin, or --from) and writes a
typed client config: the backend's features, sign-in and password policy,
OAuth provider names, cookie names and declared permission keys. Nothing else
from the description is kept. The module also exports the app's types derived
from it: User, and AppPermissionKey / AppAccess and OrgPermissionKey /
OrgAccess for each permission scope the backend has on.

  --from <file>        read the description from a file instead of stdin
  --out <file>         write the module here instead of stdout
  --import <package>   the package the module imports its type from
                       (default: the most specific @go-auth package in the
                       nearest package.json)
  --check              do not write; exit 1 if --out is missing or out of date

Example:
  go run ./cmd/describe | npx go-auth generate --out src/go-auth.config.ts
`;

export interface GenerateArgs {
  from?: string;
  out?: string;
  importFrom?: string;
  check: boolean;
}

/** Parses `generate` arguments; throws a usage message on anything unknown. */
export function parseArgs(argv: readonly string[]): GenerateArgs | "help" {
  const [command, ...rest] = argv;
  if (command === undefined || command === "-h" || command === "--help" || command === "help") return "help";
  if (command !== "generate") throw new DescribeInputError(`unknown command "${command}"\n\n${USAGE}`);
  const args: GenerateArgs = { check: false };
  for (let i = 0; i < rest.length; i++) {
    const flag = rest[i];
    if (flag === "-h" || flag === "--help") return "help";
    if (flag === "--check") {
      args.check = true;
      continue;
    }
    if (flag === "--import") {
      const value = rest[++i];
      if (value === undefined || value.startsWith("--")) throw new DescribeInputError("--import needs a package name");
      args.importFrom = value;
      continue;
    }
    if (flag === "--from" || flag === "--out") {
      const value = rest[++i];
      if (value === undefined || value.startsWith("--")) throw new DescribeInputError(`${flag} needs a file path`);
      args[flag === "--from" ? "from" : "out"] = value;
      continue;
    }
    throw new DescribeInputError(`unknown flag "${flag}"\n\n${USAGE}`);
  }
  if (args.check && args.out === undefined) throw new DescribeInputError("--check needs --out");
  return args;
}
