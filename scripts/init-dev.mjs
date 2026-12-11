// Creates .dev.vars for local development (random tokens + lease key) and writes the public JWK for clients.
import { webcrypto, randomBytes } from 'node:crypto';
import fs from 'node:fs';

if (fs.existsSync('.dev.vars') && !process.argv.includes('--force')) {
  console.log('.dev.vars already exists (use --force for a new key pair)');
  process.exit(0);
}
const { subtle } = webcrypto;
const pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const priv = await subtle.exportKey('jwk', pair.privateKey);
const pub = await subtle.exportKey('jwk', pair.publicKey);
priv.kid = pub.kid = randomBytes(6).toString('hex');
const vars = [
  `ENROLL_TOKEN=${randomBytes(24).toString('base64url')}`,
  `PANIC_TOKEN=${randomBytes(24).toString('base64url')}`,
  `LEASE_PRIVATE_JWK=${JSON.stringify(priv)}`,
  'MIN_UNLOCK_S=2',
  'LEASE_TTL_S=30',
].join('\n');
fs.writeFileSync('.dev.vars', `${vars}\n`, { mode: 0o600 });
fs.writeFileSync('.dev.public.jwk.json', JSON.stringify(pub));
console.log('Wrote .dev.vars and .dev.public.jwk.json');
