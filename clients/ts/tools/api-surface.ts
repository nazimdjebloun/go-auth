import { readFileSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";

/**
 * A package's public type surface as it ships: the .d.ts files its
 * tsconfig.build.json emits, concatenated in path order. A test snapshots it,
 * so any change to an exported type shows in the snapshot's diff.
 *
 * Packages that depend on others read those through their built dist/, as
 * a consumer does: run `pnpm build` first.
 */
export function apiSurface(packageRoot: string): { surface: string; errors: string[] } {
  const configPath = join(packageRoot, "tsconfig.build.json");
  const config = ts.parseJsonConfigFileContent(ts.readConfigFile(configPath, (p) => readFileSync(p, "utf8")).config, ts.sys, packageRoot);
  const program = ts.createProgram(config.fileNames, {
    ...config.options,
    noEmit: false,
    emitDeclarationOnly: true,
    declarationMap: false,
    sourceMap: false,
  });
  const files = new Map<string, string>();
  const result = program.emit(undefined, (name, text) => files.set(relative(join(packageRoot, "dist"), name).replaceAll("\\", "/"), text));
  const errors = [...ts.getPreEmitDiagnostics(program), ...result.diagnostics].map((d) => ts.flattenDiagnosticMessageText(d.messageText, "\n"));
  const surface = [...files]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, text]) => `// ---- ${name}\n${text}`)
    .join("\n");
  return { surface, errors };
}
