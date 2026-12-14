// Copies the OpenAPI document go-auth publishes (openapi/openapi.json in the
// repository root) to website/openapi/openapi.json, which the API reference
// pages are generated from. The copy is gitignored and refreshed on every
// dev, build and types:check, so the reference always matches the code
// beside it; keeping a local copy means Next.js never reads outside website/.

import { copyFile, mkdir } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const from = join(root, '..', 'openapi', 'openapi.json');
const to = join(root, 'openapi', 'openapi.json');

await mkdir(dirname(to), { recursive: true });
try {
  await copyFile(from, to);
} catch (error) {
  if (error.code === 'ENOENT') {
    throw new Error(
      `[openapi] ${from} not found. The site builds from inside the go-auth repository; on Vercel, keep "Include files outside the Root Directory" on.`,
    );
  }
  throw error;
}
console.log('[openapi] copied openapi/openapi.json');
