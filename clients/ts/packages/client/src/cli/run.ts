import { readFileSync, readSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { DescribeInputError, describeToConfig, parseArgs, renderConfig, USAGE } from "./generate.js";

/** How a package's copy of the CLI behaves. */
export interface CliOptions {
  /**
   * The package the generated module imports `GoAuthConfig` from when the
   * app's package.json names none of the `@go-auth` packages: the package
   * that ships this copy of the CLI. `--import` overrides both.
   */
  importFrom: string;
}

/**
 * The `@go-auth` packages, most specific first. Each one re-exports the
 * client's types, so the generated module imports from the one the app
 * depends on directly.
 */
const PACKAGES = ["@go-auth/nextjs", "@go-auth/react", "@go-auth/ssr", "@go-auth/client"] as const;

/**
 * The package the generated module imports from: the most specific
 * `@go-auth` package in the nearest package.json at or above `cwd`, or
 * `undefined` when there is none. Every package's `go-auth` bin runs the
 * same CLI, so whichever one the package manager links, the result is the same.
 */
export function detectImportFrom(cwd: string): string | undefined {
  for (let dir = cwd; ; dir = dirname(dir)) {
    let manifest: { dependencies?: Record<string, string>; devDependencies?: Record<string, string> } | undefined;
    try {
      manifest = JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as typeof manifest;
    } catch {
      manifest = undefined;
    }
    if (manifest) {
      const deps = { ...manifest.devDependencies, ...manifest.dependencies };
      return PACKAGES.find((name) => name in deps);
    }
    if (dirname(dir) === dir) return undefined;
  }
}

/**
 * Runs `go-auth generate` and returns the exit code: 0 on success, 1 when
 * `--check` finds the file out of date, 2 on bad input (reported on
 * stderr without a stack trace). Every `@go-auth/*` package's `go-auth`
 * bin calls this, with its own package name as the last-resort import.
 */
export function runCli(argv: readonly string[], options: CliOptions): number {
  try {
    return run(argv, options);
  } catch (err) {
    if (!(err instanceof DescribeInputError)) throw err;
    process.stderr.write(`go-auth: ${err.message}\n`);
    return 2;
  }
}

/** Runs the CLI with the process's arguments and sets its exit code: what a `go-auth` bin calls. */
export function main(options: CliOptions): void {
  process.exitCode = runCli(process.argv.slice(2), options);
}

function readInput(from: string | undefined): string {
  if (from !== undefined) {
    try {
      return readFileSync(from, "utf8");
    } catch (err) {
      throw new DescribeInputError(`cannot read ${from}: ${(err as Error).message}`);
    }
  }
  if (process.stdin.isTTY) throw new DescribeInputError(`no input: pipe Config.Describe() JSON in, or pass --from\n\n${USAGE}`);
  return readStdin();
}

/**
 * All of stdin. A pipe can be non-blocking (`go run ./cmd/describe | ...`
 * under pnpm): a read before the producer writes fails with EAGAIN, so wait
 * and read again until end of input.
 */
function readStdin(): string {
  const chunks: Buffer[] = [];
  const buffer = Buffer.alloc(64 * 1024);
  const pause = new Int32Array(new SharedArrayBuffer(4));
  for (;;) {
    let read: number;
    try {
      read = readSync(0, buffer, 0, buffer.length, null);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      // Windows reports the end of a pipe as an EOF error.
      if (code === "EOF") break;
      if (code !== "EAGAIN") throw err;
      Atomics.wait(pause, 0, 0, 20);
      continue;
    }
    if (read === 0) break;
    chunks.push(Buffer.from(buffer.subarray(0, read)));
  }
  return Buffer.concat(chunks).toString("utf8");
}

function readExisting(path: string): string | undefined {
  try {
    // Git may check the file out with CRLF line endings.
    return readFileSync(path, "utf8").replaceAll("\r\n", "\n");
  } catch {
    return undefined;
  }
}

function run(argv: readonly string[], options: CliOptions): number {
  const args = parseArgs(argv);
  if (args === "help") {
    process.stdout.write(USAGE);
    return 0;
  }
  const raw = readInput(args.from);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new DescribeInputError(`the input is not JSON: ${(err as Error).message}`);
  }
  const importFrom = args.importFrom ?? detectImportFrom(process.cwd()) ?? options.importFrom;
  const output = renderConfig(describeToConfig(parsed), importFrom);
  if (args.out === undefined) {
    process.stdout.write(output);
    return 0;
  }
  if (args.check) {
    if (readExisting(args.out) === output) return 0;
    process.stderr.write(`${args.out} is out of date with the backend configuration; regenerate it.\n`);
    return 1;
  }
  writeFileSync(args.out, output);
  return 0;
}
