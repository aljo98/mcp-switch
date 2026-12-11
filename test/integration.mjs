// Integration test: REAL MCP servers (examples/demo-mcp-server.mjs, built on the official MCP SDK) under the kill switch,
// against a local Worker. Two server processes run in different scopes.
// Run: npm run test:integration   (needs .dev.vars: node scripts/init-dev.mjs)
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { generateDeviceKey, fingerprintOf } from '../client/killswitch-client.mjs';
import { BASE, ROOT, PUBKEY, devVars, SoftAuth, call, loginWith, startServer, stopServer, sleep, until } from './helpers.mjs';

const DEMO = path.join(ROOT, 'examples', 'demo-mcp-server.mjs');

let ok = 0;
let bad = 0;
const t = (name, cond, extra) => {
  cond ? ok++ : bad++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : `  ${JSON.stringify(extra)?.slice(0, 400)}`}`);
};

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-int-'));
const clients = [];

async function spawnMcp(device, scope) {
  const env = {
    ...Object.fromEntries(Object.entries(process.env).filter(([, v]) => v !== undefined)),
    KILLSWITCH_URL: BASE,
    KILLSWITCH_DEVICE: device,
    KILLSWITCH_SCOPE: scope,
    KILLSWITCH_KEY_FILE: path.join(tmp, `${device}.key.json`),
    KILLSWITCH_PUBKEY: PUBKEY,
    KILLSWITCH_HEARTBEAT_S: '5',
  };
  const transport = new StdioClientTransport({ command: process.execPath, args: [DEMO], env, stderr: process.env.KS_DEBUG ? 'inherit' : 'pipe' });
  const client = new Client({ name: 'ks-integration', version: '1.0.0' }, { capabilities: {} });
  let stderr = '';
  transport.stderr?.on('data', (d) => (stderr += d));
  try {
    await client.connect(transport);
  } catch (e) {
    await sleep(500);
    console.error(`--- ${device} did not start. stderr:\n${stderr.slice(-1500)}`);
    throw e;
  }
  clients.push(client);
  return client;
}

const text = (res) => (res.content || []).map((c) => c.text || '').join('');
async function callTool(client, name, args = {}) {
  try {
    const res = await client.callTool({ name, arguments: args });
    const body = text(res);
    let json;
    try { json = JSON.parse(body); } catch { /* not JSON */ }
    return { isError: !!res.isError, body, json };
  } catch (e) {
    return { isError: true, body: String(e.message || e), json: undefined, thrown: true };
  }
}
const isBlocked = (x) => x.isError && (x.json?.killSwitch === true || /locked/i.test(x.body));
const passes = (x) => !x.isError && x.json?.killSwitch !== true;

async function main() {
  await startServer();
  console.log('--- server running');

  // owner: registration + sign-in
  const phone = new SoftAuth();
  let r = await call('/api/reg/begin', { method: 'POST', body: {}, headers: { 'x-enroll-token': devVars.ENROLL_TOKEN } });
  const fin = await call('/api/reg/finish', { method: 'POST', body: { challengeId: r.data.challengeId, response: phone.create(r.data.options), label: 'int-phone' } });
  t('owner registered', fin.status === 200, fin.data);
  const login = await loginWith(phone);
  const token = login.data.token;
  t('owner signed in', login.status === 200 && !!token, login.data);

  // devices: keys + enroll + approval
  const devices = [['it-sql', 'sql'], ['it-mem', 'memory']];
  for (const [device, scope] of devices) {
    const keyFile = path.join(tmp, `${device}.key.json`);
    await generateDeviceKey(keyFile);
    const key = JSON.parse(fs.readFileSync(keyFile, 'utf8'));
    const jwk = { kty: 'EC', crv: 'P-256', x: key.publicJwk.x, y: key.publicJwk.y };
    const en = await call('/api/device/enroll', { method: 'POST', body: { name: device, publicJwk: jwk } });
    t(`device ${device} enrolled`, en.status === 200, en.data);
    const ap = await call('/api/device/approve', { method: 'POST', token, body: { name: device, fingerprint: fingerprintOf(key.publicJwk), scopes: [scope] } });
    t(`device ${device} approved for ${scope}`, ap.status === 200, ap.data);
  }

  // real MCP servers
  const sql = await spawnMcp('it-sql', 'sql');
  const mem = await spawnMcp('it-mem', 'memory');
  const sqlTools = (await sql.listTools()).tools.map((x) => x.name);
  const memTools = (await mem.listTools()).tools.map((x) => x.name);
  t('sql MCP exposes its tools', sqlTools.includes('ping') && sqlTools.includes('echo'), sqlTools);
  t('memory MCP exposes its tools', memTools.includes('ping') && memTools.includes('echo'), memTools);

  // 1) locked: ALL tools are refused
  let a = await callTool(sql, 'ping');
  t('sql locked: ping refused with killSwitch', isBlocked(a) && a.json?.killSwitch === true, a);
  a = await callTool(sql, 'echo', { text: 'hello' });
  t('sql locked: echo refused', isBlocked(a), a);
  let m = await callTool(mem, 'ping');
  t('memory locked: ping refused', isBlocked(m), m);
  m = await callTool(mem, 'echo', { text: 'hello' });
  t('memory locked: echo refused too (every tool is blocked)', isBlocked(m), m);

  // 2) unlock sql only: sql passes, memory stays locked
  r = await call('/api/switch', { method: 'POST', token, body: { action: 'unlock', scopes: ['sql'], ttl: 120 } });
  t('unlock sql', r.status === 200, r);
  const passed = await until(async () => passes(await callTool(sql, 'echo', { text: 'hello' })), 8000, 250);
  t('sql unlocked: the call goes through', passed);
  a = await callTool(sql, 'echo', { text: 'round trip' });
  t('sql unlocked: the tool result is returned unchanged', a.body === 'round trip', a);
  m = await callTool(mem, 'ping');
  t('memory stays locked while only sql is unlocked', isBlocked(m), m);

  // 3) lock: tools are blocked within seconds
  const t0 = Date.now();
  r = await call('/api/switch', { method: 'POST', token, body: { action: 'lock', scopes: ['sql'] } });
  const blocked = await until(async () => isBlocked(await callTool(sql, 'ping')), 6000, 150);
  t(`sql blocked again after locking (${Date.now() - t0} ms)`, blocked && Date.now() - t0 < 6000);

  // 4) memory: unlock and lock
  r = await call('/api/switch', { method: 'POST', token, body: { action: 'unlock', scopes: ['memory'], ttl: 120 } });
  const memPassed = await until(async () => passes(await callTool(mem, 'ping')), 8000, 250);
  t('memory unlocked: the call goes through', memPassed);
  r = await call('/api/switch', { method: 'POST', token, body: { action: 'lock', scopes: ['memory'] } });
  const memBlocked = await until(async () => isBlocked(await callTool(mem, 'ping')), 6000, 150);
  t('memory blocked after locking', memBlocked);

  // 5) "LOCK ALL" (panic) while everything is unlocked
  await call('/api/switch', { method: 'POST', token, body: { action: 'unlock', scopes: ['sql', 'memory'], ttl: 120 } });
  await until(async () => passes(await callTool(sql, 'ping')), 8000, 250);
  r = await call('/api/panic', { method: 'POST', headers: { 'x-panic-token': devVars.PANIC_TOKEN }, body: {} });
  t('panic accepted', r.status === 200, r);
  const allBlocked = await until(async () => isBlocked(await callTool(sql, 'ping')) && isBlocked(await callTool(mem, 'ping')), 6000, 150);
  t('panic locks sql and memory', allBlocked);

  console.log(`\n${ok} PASS, ${bad} FAIL`);
}

try {
  await main();
} catch (e) {
  console.error('TEST ERROR', e);
  bad++;
} finally {
  for (const c of clients) await c.close().catch(() => {});
  stopServer();
  await sleep(200);
  fs.rmSync(tmp, { recursive: true, force: true });
  process.exit(bad ? 1 : 0);
}
