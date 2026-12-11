// Uploads the secrets from .secrets/ to the production Worker (needs `wrangler login`).
// Run: node scripts/put-secrets.mjs
// Expects .secrets/lease.private.jwk.json (npm run keygen -- .secrets/lease) and .secrets/tokens.json ({"ENROLL_TOKEN": "...", "PANIC_TOKEN": "..."}).
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const wrangler = path.join(ROOT, 'node_modules', 'wrangler', 'bin', 'wrangler.js');
const tokens = JSON.parse(fs.readFileSync(path.join(ROOT, '.secrets', 'tokens.json'), 'utf8'));
const secrets = {
  LEASE_PRIVATE_JWK: fs.readFileSync(path.join(ROOT, '.secrets', 'lease.private.jwk.json'), 'utf8').trim(),
  ENROLL_TOKEN: tokens.ENROLL_TOKEN,
  PANIC_TOKEN: tokens.PANIC_TOKEN,
};

for (const [name, value] of Object.entries(secrets)) {
  const r = spawnSync(process.execPath, [wrangler, 'secret', 'put', name, '--env', 'production'], { cwd: ROOT, input: value, stdio: ['pipe', 'inherit', 'inherit'] });
  if (r.status !== 0) {
    console.error(`ERROR while uploading ${name}`);
    process.exit(1);
  }
}
console.log('Secrets uploaded. Next step: npm run deploy');
