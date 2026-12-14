// Package-manager tabs for ```npm code blocks.
//
// Fumadocs converts each line with npm-to-yarn, which turns `npx go-auth` into
// `pnpm dlx go-auth`: that downloads a package called go-auth from the
// registry instead of running the command the SDK installed. `go-auth` is a
// local binary, so `npx` becomes each manager's way of running one, wherever it
// appears in the line (after a pipe, too).

import convert from 'npm-to-yarn';
import type { RemarkNpmOptions } from 'fumadocs-core/mdx-plugins';

type Manager = 'pnpm' | 'yarn' | 'bun';

const runLocal: Record<Manager, string> = {
  pnpm: 'pnpm exec ',
  yarn: 'yarn ',
  bun: 'bunx ',
};

function lines(command: string, manager: Manager): string {
  return command
    .split('\n')
    .map((line) => (/\bnpx /.test(line) ? line.replace(/\bnpx /g, runLocal[manager]) : convert(line, manager)))
    .join('\n');
}

export const remarkNpmOptions: RemarkNpmOptions = {
  persist: { id: 'package-manager' },
  packageManagers: [
    { name: 'npm', command: (command) => command },
    { name: 'pnpm', command: (command) => lines(command, 'pnpm') },
    { name: 'yarn', command: (command) => lines(command, 'yarn') },
    { name: 'bun', command: (command) => lines(command, 'bun') },
  ],
};
