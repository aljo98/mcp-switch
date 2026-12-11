// @ts-nocheck
/**
 * Kill switch client (canonical file: client/killswitch-client.mjs).
 * Copy it into each MCP server with `npm run sync-client -- <destination>` - do not edit the copies by hand.
 *
 * No dependencies (Node >= 20). Configuration through the environment:
 *   KILLSWITCH_URL         https://switch.<domain>   (without it the client is DISABLED - development only)
 *   KILLSWITCH_DEVICE      name of an approved device (e.g. my-pc)
 *   KILLSWITCH_SCOPE       scope this process belongs to (e.g. sql | memory, see SCOPES in src/util.ts)
 *   KILLSWITCH_KEY_FILE    path to the device private key (default ~/.mcp-switch/<device>.key.json)
 *   KILLSWITCH_PUBKEY      Worker public JWK (JSON), or use KILLSWITCH_PUBKEY_FILE
 *   KILLSWITCH_HASH_PATHS  folders/files to hash as the code hash (comma separated); default: folder of the entry script
 *   KILLSWITCH_HEARTBEAT_S lease renewal interval (default 20 s; 60 s while the WebSocket is connected)
 *   KILLSWITCH_GRACE_S     tolerance for network outages after the lease expires (default 0 = fail-closed)
 *
 * Principle: without a valid, signed lease everything is LOCKED.
 */
import { createHash, randomBytes, webcrypto } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';

const { subtle } = webcrypto;
const ES = { name: 'ECDSA', namedCurve: 'P-256' };
const SIGN = { name: 'ECDSA', hash: 'SHA-256' };
const enc = new TextEncoder();

export class KillSwitchLocked extends Error {
  constructor(message, info = {}) {
    super(message);
    this.name = 'KillSwitchLocked';
    this.info = info;
  }
}

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const fromB64u = (s) => Buffer.from(s, 'base64url');

// ------------------------------------------------------------------ keys and hash
export async function generateDeviceKey(file) {
  const pair = await subtle.generateKey(ES, true, ['sign', 'verify']);
  const privateJwk = await subtle.exportKey('jwk', pair.privateKey);
  const publicJwk = await subtle.exportKey('jwk', pair.publicKey);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify({ privateJwk, publicJwk }), { mode: 0o600 });
  return { privateJwk, publicJwk };
}

export function loadDeviceKey(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

export function fingerprintOf(jwk) {
  const hex = createHash('sha256').update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest('hex').slice(0, 16);
  return hex.replace(/(.{4})/g, '$1-').replace(/-$/, '');
}

async function signMessage(privateJwk, message) {
  const key = await subtle.importKey('jwk', privateJwk, ES, false, ['sign']);
  return b64u(await subtle.sign(SIGN, key, enc.encode(message)));
}

/** Code hash: SHA-256 over a sorted list of (relative path, file SHA-256). OS independent. */
export function computeCodeHash(paths, { maxFiles = 6000, maxBytes = 50 * 1024 * 1024 } = {}) {
  const entries = [];
  let count = 0;
  const walk = (base, current) => {
    for (const ent of fs.readdirSync(current, { withFileTypes: true })) {
      if (ent.name === 'node_modules' || ent.name === '.git') continue;
      const full = path.join(current, ent.name);
      if (ent.isDirectory()) walk(base, full);
      else if (ent.isFile()) {
        if (++count > maxFiles) throw new Error(`Too many files to hash (> ${maxFiles})`);
        const stat = fs.statSync(full);
        if (stat.size > maxBytes) continue;
        const rel = path.relative(base, full).split(path.sep).join('/');
        entries.push(`${rel}\0${createHash('sha256').update(fs.readFileSync(full)).digest('hex')}`);
      }
    }
  };
  for (const p of paths) {
    const abs = path.resolve(p);
    const stat = fs.statSync(abs);
    if (stat.isDirectory()) walk(abs, abs);
    else entries.push(`${path.basename(abs)}\0${createHash('sha256').update(fs.readFileSync(abs)).digest('hex')}`);
  }
  entries.sort();
  return createHash('sha256').update(entries.join('\n')).digest('hex');
}

// ------------------------------------------------------------------ configuration
export function loadConfig(env = process.env, overrides = {}) {
  const device = overrides.device ?? env.KILLSWITCH_DEVICE ?? '';
  let pubkey = null;
  try {
    const raw = env.KILLSWITCH_PUBKEY_FILE ? fs.readFileSync(env.KILLSWITCH_PUBKEY_FILE, 'utf8') : env.KILLSWITCH_PUBKEY;
    if (raw) pubkey = JSON.parse(raw);
  } catch {
    pubkey = null;
  }
  const url = (overrides.url ?? env.KILLSWITCH_URL ?? '').replace(/\/+$/, '');
  return {
    enabled: Boolean(url) && String(env.KILLSWITCH_ENABLED ?? 'true').toLowerCase() !== 'false',
    url,
    device,
    scope: overrides.scope ?? env.KILLSWITCH_SCOPE ?? '',
    keyFile: overrides.keyFile ?? env.KILLSWITCH_KEY_FILE ?? path.join(os.homedir(), '.mcp-switch', `${device || 'device'}.key.json`),
    pubkey,
    hashPaths: (overrides.hashPaths ?? env.KILLSWITCH_HASH_PATHS ?? '')
      .toString()
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    heartbeatMs: Math.max(5, Number(env.KILLSWITCH_HEARTBEAT_S ?? 20)) * 1000,
    graceMs: Math.max(0, Number(env.KILLSWITCH_GRACE_S ?? 0)) * 1000,
    log: overrides.log ?? ((level, msg) => process.stderr.write(`[killswitch] ${level}: ${msg}\n`)),
  };
}

// ------------------------------------------------------------------ JWS (ES256)
async function verifyLease(token, pubkey, expect) {
  const [h, p, s] = String(token).split('.');
  if (!h || !p || !s) throw new Error('malformed token');
  const key = await subtle.importKey('jwk', pubkey, ES, false, ['verify']);
  const ok = await subtle.verify(SIGN, key, fromB64u(s), enc.encode(`${h}.${p}`));
  if (!ok) throw new Error('invalid lease signature');
  const claims = JSON.parse(fromB64u(p).toString('utf8'));
  if (claims.iss !== 'mcp-switch') throw new Error('wrong issuer');
  if (claims.sub !== expect.device || claims.scope !== expect.scope) throw new Error('lease is not for this device/scope');
  if (!(claims.exp * 1000 > Date.now())) throw new Error('lease expired');
  return claims;
}

// ------------------------------------------------------------------ client
export function createKillSwitch(overrides = {}) {
  const cfg = loadConfig(process.env, overrides);
  let lease = null; // { token, exp (ms), claims }
  let reason = cfg.enabled ? 'no lease yet' : 'disabled';
  let started = false;
  let stopped = false;
  let heartbeat = null;
  let ws = null;
  let wsTimer = null;
  let wsBackoff = 5000;
  let pingTimer = null;
  let codeHash = '';
  let deviceKey = null;
  let lastOkAt = 0;
  const lockHandlers = new Set();

  const wsConnected = () => ws && ws.readyState === 1;

  function setLocked(why) {
    const was = Boolean(lease);
    lease = null;
    reason = why;
    if (was) {
      cfg.log('warn', `LOCKED (${why})`);
      for (const h of lockHandlers) {
        try {
          h(why);
        } catch (e) {
          cfg.log('error', `onLock: ${e.message}`);
        }
      }
    }
  }

  async function requestBody(prefix) {
    const ts = Date.now();
    const nonce = randomBytes(12).toString('base64url');
    const hash = prefix === 'lease' ? codeHash : '';
    const sig = await signMessage(deviceKey.privateJwk, `${prefix}|${cfg.device}|${cfg.scope}|${ts}|${nonce}|${hash}`);
    return { device: cfg.device, scope: cfg.scope, ts, nonce, hash, sig };
  }

  async function refresh() {
    if (!cfg.enabled || stopped) return;
    try {
      const body = await requestBody('lease');
      const res = await fetch(`${cfg.url}/api/lease`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(8000),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.token) {
        const claims = await verifyLease(data.token, cfg.pubkey, { device: cfg.device, scope: cfg.scope });
        const wasLocked = !lease;
        lease = { token: data.token, exp: claims.exp * 1000, claims };
        lastOkAt = Date.now();
        reason = 'unlocked';
        if (wasLocked) cfg.log('info', `UNLOCKED until ${new Date(data.until ?? claims.exp * 1000).toLocaleTimeString()}`);
      } else if (res.status === 403 || res.status === 503) {
        setLocked(data.reason ? `${data.reason}${data.error ? `: ${data.error}` : ''}` : data.error || `HTTP ${res.status}`);
      } else {
        throw new Error(`HTTP ${res.status}`);
      }
    } catch (e) {
      // Network or server unreachable: an existing lease stays valid until it expires (then locked).
      if (lease && lease.exp + cfg.graceMs <= Date.now()) setLocked(`lease expired, server unreachable (${e.message})`);
      else if (!lease) reason = `server unreachable (${e.message})`;
    }
  }

  async function connectWs() {
    if (!cfg.enabled || stopped || typeof WebSocket !== 'function') return;
    try {
      const b = await requestBody('ws');
      const q = new URLSearchParams({ device: b.device, scope: b.scope, ts: String(b.ts), nonce: b.nonce, sig: b.sig });
      const socket = new WebSocket(`${cfg.url.replace(/^http/, 'ws')}/api/ws?${q}`);
      ws = socket;
      socket.onopen = () => {
        wsBackoff = 5000;
        clearInterval(pingTimer);
        pingTimer = setInterval(() => {
          try {
            socket.send('ping');
          } catch {
            /* ignore */
          }
        }, 25_000);
        pingTimer.unref?.();
      };
      socket.onmessage = (ev) => {
        let msg;
        try {
          msg = JSON.parse(String(ev.data));
        } catch {
          return;
        }
        if (msg.type === 'lock' && (!msg.scopes || msg.scopes.includes(cfg.scope))) setLocked(`signal: ${msg.reason ?? 'lock'}`);
        else if (msg.type === 'refresh' && (!msg.scopes || msg.scopes.includes(cfg.scope))) void refresh();
      };
      socket.onclose = () => {
        clearInterval(pingTimer);
        if (ws === socket) ws = null;
        if (!stopped) {
          wsTimer = setTimeout(connectWs, wsBackoff);
          wsTimer.unref?.();
          wsBackoff = Math.min(wsBackoff * 2, 60_000);
        }
      };
      socket.onerror = () => {
        try {
          socket.close();
        } catch {
          /* ignore */
        }
      };
    } catch (e) {
      wsTimer = setTimeout(connectWs, wsBackoff);
      wsTimer.unref?.();
      wsBackoff = Math.min(wsBackoff * 2, 60_000);
    }
  }

  function scheduleHeartbeat() {
    clearTimeout(heartbeat);
    const interval = wsConnected() ? Math.max(cfg.heartbeatMs, 60_000) : cfg.heartbeatMs;
    heartbeat = setTimeout(async () => {
      await refresh();
      if (!stopped) scheduleHeartbeat();
    }, interval);
    heartbeat.unref?.();
  }

  async function start() {
    if (started) return api;
    started = true;
    if (!cfg.enabled) {
      cfg.log('warn', 'KILLSWITCH_URL is not set - kill switch is DISABLED (development only)');
      return api;
    }
    const problems = [];
    if (!cfg.device) problems.push('KILLSWITCH_DEVICE');
    if (!/^[a-z0-9_-]+$/.test(cfg.scope)) problems.push('KILLSWITCH_SCOPE');
    if (!cfg.pubkey) problems.push('KILLSWITCH_PUBKEY');
    try {
      deviceKey = loadDeviceKey(cfg.keyFile);
    } catch {
      problems.push(`device key (${cfg.keyFile})`);
    }
    if (problems.length) {
      reason = `invalid configuration: ${problems.join(', ')}`;
      cfg.log('error', `${reason} - stays LOCKED`);
      return api;
    }
    try {
      const paths = cfg.hashPaths.length ? cfg.hashPaths : process.argv[1] ? [path.dirname(path.resolve(process.argv[1]))] : [];
      codeHash = paths.length ? computeCodeHash(paths) : '';
    } catch (e) {
      cfg.log('warn', `code hash could not be computed: ${e.message}`);
    }
    await refresh();
    scheduleHeartbeat();
    void connectWs();
    return api;
  }

  function isUnlocked() {
    if (!cfg.enabled) return true;
    return Boolean(lease && lease.exp + cfg.graceMs > Date.now());
  }

  function assertUnlocked() {
    if (isUnlocked()) return;
    throw new KillSwitchLocked(
      `MCP is locked (kill switch, scope "${cfg.scope}"): ${reason}. Only the owner can unlock it, in the MCP Kill Switch app.`,
      { scope: cfg.scope, reason },
    );
  }

  function stop() {
    stopped = true;
    clearTimeout(heartbeat);
    clearTimeout(wsTimer);
    clearInterval(pingTimer);
    try {
      ws?.close();
    } catch {
      /* ignore */
    }
  }

  const api = {
    cfg,
    start,
    stop,
    isUnlocked,
    assertUnlocked,
    refresh,
    onLock: (fn) => {
      lockHandlers.add(fn);
      return () => lockHandlers.delete(fn);
    },
    state: () => ({ enabled: cfg.enabled, unlocked: isUnlocked(), reason, scope: cfg.scope, device: cfg.device, exp: lease?.exp ?? 0, codeHash, ws: Boolean(wsConnected()), lastOkAt }),
  };
  return api;
}
