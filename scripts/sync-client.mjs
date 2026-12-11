// Copies the canonical client into other projects (do not edit the copies by hand).
// Usage: node scripts/sync-client.mjs <destination-file> [<destination-file> ...]
//   e.g. node scripts/sync-client.mjs ../my-mcp/src/killswitch.ts ../other-mcp/killswitch-client.mjs
// A destination whose folder does not exist is skipped. Existing CRLF line endings are preserved.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SRC = path.join(ROOT, 'client', 'killswitch-client.mjs');
const targets = process.argv.slice(2);
if (!targets.length) {
  console.error('Usage: node scripts/sync-client.mjs <destination-file> [<destination-file> ...]');
  process.exit(1);
}

const body = fs.readFileSync(SRC, 'utf8');
const banner = '// COPY - do not edit. Source: client/killswitch-client.mjs in mcp-switch (update with: npm run sync-client -- <destination>)\n';
const out = body.replace(/^(\/\/ @ts-nocheck\n)/, `$1${banner}`);
let n = 0;
for (const rel of targets) {
  const dest = path.resolve(process.cwd(), rel);
  if (!fs.existsSync(path.dirname(dest))) {
    console.log(`SKIPPED (folder does not exist): ${rel}`);
    continue;
  }
  const crlf = fs.existsSync(dest) && fs.readFileSync(dest, 'utf8').includes('\r\n');
  fs.writeFileSync(dest, crlf ? out.replace(/\n/g, '\r\n') : out);
  console.log(`OK ${rel}`);
  n += 1;
}
console.log(`${n}/${targets.length} copies updated`);
