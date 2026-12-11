#!/usr/bin/env node
// CLI for the kill switch client.
//   node killswitch-cli.mjs enroll <device> --url https://switch.<domain> [--key-file path]
//   node killswitch-cli.mjs status <device> --url ... --pubkey-file <public.jwk.json> --scope <scope> [--key-file path]
//   node killswitch-cli.mjs hash <path> [<path> ...]
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { computeCodeHash, createKillSwitch, fingerprintOf, generateDeviceKey, loadDeviceKey } from './killswitch-client.mjs';

const args = process.argv.slice(2);
const cmd = args.shift();
const opt = (name) => {
  const i = args.indexOf(`--${name}`);
  if (i < 0) return undefined;
  const v = args[i + 1];
  args.splice(i, 2);
  return v;
};

async function main() {
  if (cmd === 'hash') {
    if (!args.length) throw new Error('Usage: hash <path> [<path> ...]');
    console.log(computeCodeHash(args));
    return;
  }
  const device = args[0];
  const url = (opt('url') ?? process.env.KILLSWITCH_URL ?? '').replace(/\/$/, '');
  const keyFile = opt('key-file') ?? process.env.KILLSWITCH_KEY_FILE ?? path.join(os.homedir(), '.mcp-switch', `${device}.key.json`);
  if (!device || !url) throw new Error('Usage: <enroll|status> <device> --url https://switch.<domain>');

  if (cmd === 'enroll') {
    const key = fs.existsSync(keyFile) ? loadDeviceKey(keyFile) : await generateDeviceKey(keyFile);
    const res = await fetch(`${url}/api/device/enroll`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: device, publicJwk: { kty: key.publicJwk.kty, crv: key.publicJwk.crv, x: key.publicJwk.x, y: key.publicJwk.y } }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    console.log(`Device "${device}": ${data.status}`);
    console.log(`Fingerprint: ${fingerprintOf(key.publicJwk)}   (compare it with the one in the MCP Kill Switch app, then approve)`);
    console.log(`Key: ${keyFile}`);
    return;
  }

  if (cmd === 'status') {
    const scope = opt('scope') ?? 'sql';
    const pubFile = opt('pubkey-file') ?? process.env.KILLSWITCH_PUBKEY_FILE;
    if (!pubFile) throw new Error('Missing --pubkey-file');
    process.env.KILLSWITCH_PUBKEY_FILE = pubFile;
    const client = createKillSwitch({ url, device, scope, keyFile, log: (l, m) => console.log(`  [${l}] ${m}`) });
    await client.start();
    console.log(JSON.stringify(client.state(), null, 2));
    client.stop();
    return;
  }
  throw new Error('Unknown command. Use: enroll | status | hash');
}

main().catch((e) => {
  console.error(`Error: ${e.message}`);
  process.exit(1);
});
