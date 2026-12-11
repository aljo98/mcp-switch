// Shared test helpers: programmatic WebAuthn authenticator, HTTP, local Worker start-up (wrangler dev).
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const PORT = 8799;
export const BASE = `http://localhost:${PORT}`;
export const devVars = Object.fromEntries(fs.readFileSync(path.join(ROOT, '.dev.vars'), 'utf8').split(/\r?\n/).filter(Boolean).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
export const PUBKEY = fs.readFileSync(path.join(ROOT, '.dev.public.jwk.json'), 'utf8');

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export async function until(fn, ms = 6000, step = 100) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await fn()) return true;
    await sleep(step);
  }
  return false;
}

// ------------------------------------------------------------------ programmatic WebAuthn authenticator
const b64u = (b) => Buffer.from(b).toString('base64url');
const sha = (b) => createHash('sha256').update(b).digest();
function head(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  const b = Buffer.alloc(3);
  b[0] = (major << 5) | 25;
  b.writeUInt16BE(n, 1);
  return b;
}
function cbor(v) {
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (typeof v === 'string') {
    const b = Buffer.from(v);
    return Buffer.concat([head(3, b.length), b]);
  }
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, val]) => [cbor(k), cbor(val)])]);
  throw new Error('cbor: unsupported type');
}
export class SoftAuth {
  constructor(rpId = 'localhost', origin = BASE) {
    this.rpId = rpId;
    this.origin = origin;
    this.credId = randomBytes(32);
    const kp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    this.priv = kp.privateKey;
    this.jwk = kp.publicKey.export({ format: 'jwk' });
    this.counter = 0;
  }
  create(options) {
    const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: options.challenge, origin: this.origin, crossOrigin: false }));
    const cose = cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(this.jwk.x, 'base64url')], [-3, Buffer.from(this.jwk.y, 'base64url')]]));
    const idLen = Buffer.alloc(2);
    idLen.writeUInt16BE(this.credId.length);
    const authData = Buffer.concat([sha(this.rpId), Buffer.from([0x45]), Buffer.alloc(4), Buffer.alloc(16), idLen, this.credId, cose]);
    const attObj = cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
    return {
      id: b64u(this.credId), rawId: b64u(this.credId), type: 'public-key', authenticatorAttachment: 'platform', clientExtensionResults: {},
      response: { clientDataJSON: b64u(clientData), attestationObject: b64u(attObj), transports: ['internal'] },
    };
  }
  get(options, { uv = true } = {}) {
    this.counter += 1;
    const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: options.challenge, origin: this.origin, crossOrigin: false }));
    const cnt = Buffer.alloc(4);
    cnt.writeUInt32BE(this.counter);
    const authData = Buffer.concat([sha(this.rpId), Buffer.from([uv ? 0x05 : 0x01]), cnt]);
    const sig = sign('sha256', Buffer.concat([authData, sha(clientData)]), { key: this.priv, dsaEncoding: 'der' });
    return {
      id: b64u(this.credId), rawId: b64u(this.credId), type: 'public-key', authenticatorAttachment: 'platform', clientExtensionResults: {},
      response: { clientDataJSON: b64u(clientData), authenticatorData: b64u(authData), signature: b64u(sig), userHandle: b64u('owner') },
    };
  }
}

// ------------------------------------------------------------------ HTTP helper
export async function call(p, { method = 'GET', body, headers = {}, token } = {}) {
  const res = await fetch(`${BASE}${p}`, {
    method,
    headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data, headers: res.headers };
}
export async function loginWith(auth, opts) {
  const b = await call('/api/auth/begin', { method: 'POST', body: {} });
  if (b.status !== 200) return { status: b.status, data: b.data };
  const f = await call('/api/auth/finish', { method: 'POST', body: { challengeId: b.data.challengeId, response: auth.get(b.data.options, opts) } });
  return f;
}

// ------------------------------------------------------------------ server start-up
let server;
export function stopServer() {
  if (!server) return;
  if (process.platform === 'win32') spawnSync('taskkill', ['/PID', String(server.pid), '/T', '/F'], { stdio: 'ignore' });
  else server.kill('SIGKILL');
}
process.on('exit', stopServer);

export async function startServer() {
  const state = path.join(ROOT, '.wrangler', 'e2e-state');
  fs.rmSync(state, { recursive: true, force: true });
  const bin = path.join(ROOT, 'node_modules', 'wrangler', 'bin', 'wrangler.js');
  server = spawn(process.execPath, [bin, 'dev', '--local', '--port', String(PORT), '--persist-to', state, '--var', `ORIGIN:${BASE}`], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  globalThis.serverLog = () => log;
  server.stdout.on('data', (d) => (log += d));
  server.stderr.on('data', (d) => (log += d));
  const ready = await until(async () => {
    try {
      return (await fetch(`${BASE}/api/public`)).ok;
    } catch {
      return false;
    }
  }, 60_000, 500);
  if (!ready) {
    console.error(log.slice(-2000));
    throw new Error('wrangler dev did not start');
  }
}

