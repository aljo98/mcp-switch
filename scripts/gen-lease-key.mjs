// Creates an ES256 key pair for signing lease tokens.
//  - private JWK -> Worker secret LEASE_PRIVATE_JWK (never commit it)
//  - public JWK  -> KILLSWITCH_PUBKEY on the clients (MCP servers, bridges)
import { webcrypto } from 'node:crypto';
import fs from 'node:fs';

const { subtle } = webcrypto;
const pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const priv = await subtle.exportKey('jwk', pair.privateKey);
const pub = await subtle.exportKey('jwk', pair.publicKey);
const kid = Buffer.from(await subtle.digest('SHA-256', Buffer.from(JSON.stringify({ crv: pub.crv, kty: pub.kty, x: pub.x, y: pub.y })))).toString('hex').slice(0, 16);
priv.kid = kid;
pub.kid = kid;
const out = process.argv[2];
if (out) {
  fs.writeFileSync(`${out}.private.jwk.json`, JSON.stringify(priv), { mode: 0o600 });
  fs.writeFileSync(`${out}.public.jwk.json`, JSON.stringify(pub));
  console.log(`Wrote ${out}.private.jwk.json (SECRET) and ${out}.public.jwk.json (public), kid=${kid}`);
} else {
  console.log('LEASE_PRIVATE_JWK=' + JSON.stringify(priv));
  console.log('KILLSWITCH_PUBKEY=' + JSON.stringify(pub));
}
