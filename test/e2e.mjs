// E2E: a real local Worker (wrangler dev) + a programmatic WebAuthn authenticator + the real kill switch client.
// Run: npm test   (needs .dev.vars: node scripts/init-dev.mjs)
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createKillSwitch, generateDeviceKey, fingerprintOf, computeCodeHash } from '../client/killswitch-client.mjs';

import { BASE, PORT, ROOT, devVars, PUBKEY, SoftAuth, call, loginWith, startServer, stopServer, until, sleep } from './helpers.mjs';
void PORT;

let ok = 0;
let bad = 0;
const t = (name, cond, extra) => {
  cond ? ok++ : bad++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : `  ${JSON.stringify(extra)?.slice(0, 300)}`}`);
};

// ------------------------------------------------------------------ clients
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-e2e-'));
async function newClient(device, scope, extra = {}) {
  const keyFile = path.join(tmp, `${device}.key.json`);
  if (!fs.existsSync(keyFile)) await generateDeviceKey(keyFile);
  process.env.KILLSWITCH_PUBKEY = PUBKEY;
  const logs = [];
  const c = createKillSwitch({ url: BASE, device, scope, keyFile, log: (l, m) => logs.push(`${l}: ${m}`), ...extra });
  c.logs = logs;
  return c;
}
async function enrollDevice(device) {
  const key = JSON.parse(fs.readFileSync(path.join(tmp, `${device}.key.json`), 'utf8'));
  const r = await call('/api/device/enroll', { method: 'POST', body: { name: device, publicJwk: { kty: 'EC', crv: 'P-256', x: key.publicJwk.x, y: key.publicJwk.y } } });
  return { r, fp: fingerprintOf(key.publicJwk) };
}

// ================================================================== TEST
async function main() {
  await startServer();
  console.log('--- server running');

  // PWA and headers
  const root = await fetch(`${BASE}/`);
  const html = await root.text();
  t('PWA: / returns HTML', root.status === 200 && html.includes('MCP Kill Switch'), root.status);
  t('PWA: CSP header is set', (root.headers.get('content-security-policy') || '').includes("default-src 'self'"), root.headers.get('content-security-policy'));
  const appjs = await fetch(`${BASE}/app.js`);
  t('PWA: app.js is served', appjs.status === 200 && (await appjs.text()).includes('navigator.credentials'));
  const manifest = await (await fetch(`${BASE}/manifest.webmanifest`)).json();
  t('PWA: manifest has a "Lock all" shortcut', manifest.shortcuts?.[0]?.url?.includes('lock-all'), manifest);

  // public state, unauthorized access
  let r = await call('/api/public');
  t('public: not enrolled yet', r.data.enrolled === false, r.data);
  r = await call('/api/status');
  t('status without a session -> 401', r.status === 401, r.status);
  r = await call('/api/switch', { method: 'POST', body: { action: 'lock' } });
  t('switch without a session -> 401', r.status === 401, r.status);

  // registration
  const phone = new SoftAuth();
  r = await call('/api/reg/begin', { method: 'POST', body: {}, headers: { 'x-enroll-token': 'wrong' } });
  t('registration with a wrong ENROLL_TOKEN -> 403', r.status === 403, r.status);
  r = await call('/api/reg/begin', { method: 'POST', body: {}, headers: { 'x-enroll-token': devVars.ENROLL_TOKEN } });
  t('registration begin with a valid token', r.status === 200 && r.data.options?.challenge, r.data);
  const fin = await call('/api/reg/finish', { method: 'POST', body: { challengeId: r.data.challengeId, response: phone.create(r.data.options), label: 'test-phone' } });
  t('registration finish: passkey accepted + recovery code', fin.status === 200 && /^[A-Z2-9]{5}(-[A-Z2-9]{5}){4}$/.test(fin.data.recoveryCode || ''), { status: fin.status, data: fin.data });
  let recovery = fin.data.recoveryCode;
  r = await call('/api/reg/begin', { method: 'POST', body: {}, headers: { 'x-enroll-token': devVars.ENROLL_TOKEN } });
  t('ENROLL_TOKEN stops working after the first registration (a session is required)', r.status === 401, r);

  // sign-in
  const bad1 = await loginWith(new SoftAuth());
  t('sign-in with a foreign passkey rejected', bad1.status === 403, bad1);
  let login = await loginWith(phone, { uv: false });
  t('sign-in without user verification (UV) rejected', login.status === 403, login.data);
  login = await loginWith(phone);
  t('sign-in with the passkey succeeds', login.status === 200 && login.data.uv === true && login.data.token, login.data);
  let token = login.data.token;
  const replay = await call('/api/auth/finish', { method: 'POST', body: { challengeId: 'x', response: phone.get({ challenge: 'x' }) } });
  t('challenge replay rejected', replay.status === 400, replay);

  // devices
  const sqlHost = await newClient('pc-test', 'sql');
  await sqlHost.start();
  t('unregistered device: locked', !sqlHost.isUnlocked() && /device_unknown|not registered|unreachable/.test(sqlHost.state().reason), sqlHost.state());
  let en = await enrollDevice('pc-test');
  t('device: enroll -> pending + fingerprint', en.r.status === 200 && en.r.data.status === 'pending' && en.r.data.fingerprint === en.fp, en.r);
  await sqlHost.refresh();
  t('pending device gets no lease', !sqlHost.isUnlocked() && /device_pending/.test(sqlHost.state().reason), sqlHost.state());
  r = await call('/api/device/approve', { method: 'POST', token, body: { name: 'pc-test', fingerprint: 'XXXX', scopes: ['sql'] } });
  t('approval with a wrong fingerprint rejected', r.status === 409, r);
  r = await call('/api/device/approve', { method: 'POST', token, body: { name: 'pc-test', fingerprint: en.fp, scopes: ['sql', 'memory'] } });
  t('device approval (fresh biometrics)', r.status === 200, r);

  // locked by default
  await sqlHost.refresh();
  t('approved device but switch locked -> no lease', !sqlHost.isUnlocked() && /locked/.test(sqlHost.state().reason), sqlHost.state());
  let threw = false;
  try {
    sqlHost.assertUnlocked();
  } catch (e) {
    threw = e.name === 'KillSwitchLocked' && /locked/i.test(e.message);
  }
  t('assertUnlocked throws KillSwitchLocked with a clear message', threw);

  // unlock
  t('client is connected over WebSocket (after device approval)', await until(() => sqlHost.state().ws, 20000), sqlHost.state());
  r = await call('/api/switch', { method: 'POST', token, body: { action: 'unlock', scopes: ['sql'], ttl: 60 } });
  t('unlock sql', r.status === 200, r);
  const tUnlock = Date.now();
  t('WebSocket "refresh" push unlocks the client < 3 s', (await until(() => sqlHost.isUnlocked(), 3000, 50)), sqlHost.state());
  void tUnlock;
  const memHost = await newClient('pc-test', 'memory');
  await memHost.start();
  t('memory scope stays locked while sql is unlocked', !memHost.isUnlocked(), memHost.state());

  // instant lock
  const tLock = Date.now();
  r = await call('/api/switch', { method: 'POST', token, body: { action: 'lock', scopes: ['sql'] } });
  const fast = await until(() => !sqlHost.isUnlocked(), 4000, 50);
  t(`lock over WebSocket < 3 s (measured ${Date.now() - tLock} ms)`, fast && Date.now() - tLock < 3000, sqlHost.state());

  // panic token: it only locks
  await call('/api/switch', { method: 'POST', token, body: { action: 'unlock', scopes: ['sql', 'memory'], ttl: 60 } });
  await until(() => sqlHost.isUnlocked() && memHost.isUnlocked(), 8000);
  r = await call('/api/panic', { method: 'POST', headers: { 'x-panic-token': 'wrong' } });
  t('panic with a wrong token -> 403', r.status === 403, r.status);
  r = await call('/api/panic', { method: 'POST', headers: { 'x-panic-token': devVars.PANIC_TOKEN } });
  t('panic token locks everything', r.status === 200 && (await until(() => !sqlHost.isUnlocked() && !memHost.isUnlocked(), 4000, 50)), r);

  // unlock expiry (alarm)
  await call('/api/switch', { method: 'POST', token, body: { action: 'unlock', scopes: ['memory'], ttl: 2 } });
  t('short unlock of memory', await until(() => memHost.isUnlocked(), 6000));
  t('after expiry (alarm + lease exp) it locks automatically', await until(() => !memHost.isUnlocked(), 8000, 100), memHost.state());
  t('the server really locked the memory scope (alarm)', await until(async () => (await call('/api/status', { token })).data.state.memory.locked, 4000, 100));

  // code integrity (hash)
  const code = path.join(tmp, 'code');
  fs.mkdirSync(code);
  fs.writeFileSync(path.join(code, 'index.js'), 'console.log(1)');
  const hashed = await newClient('hash-test', 'sql', { hashPaths: [code] });
  await hashed.start();
  en = await enrollDevice('hash-test');
  await call('/api/device/approve', { method: 'POST', token, body: { name: 'hash-test', fingerprint: en.fp, scopes: ['sql'] } });
  await call('/api/switch', { method: 'POST', token, body: { action: 'unlock', scopes: ['sql'], ttl: 60 } });
  await hashed.refresh();
  t('without hash enforcement: lease issued', hashed.isUnlocked(), hashed.state());
  const h1 = computeCodeHash([code]);
  t('client reported the correct code hash', hashed.state().codeHash === h1, [hashed.state().codeHash, h1]);
  let st = await call('/api/status', { token });
  t('status: the hash is among the seen ones', st.data.seenHashes.some((x) => x.hash === h1), st.data.seenHashes);
  await call('/api/policy', { method: 'POST', token, body: { hashEnforce: true } });
  await hashed.refresh();
  t('hash enforcement: unapproved hash -> locked', !hashed.isUnlocked() && /hash_mismatch/.test(hashed.state().reason), hashed.state());
  await call('/api/hash/approve', { method: 'POST', token, body: { scope: 'sql', hash: h1, label: 'e2e' } });
  await hashed.refresh();
  t('approved hash -> lease issued', hashed.isUnlocked(), hashed.state());
  hashed.stop();
  fs.writeFileSync(path.join(code, 'index.js'), 'console.log("changed")');
  const tampered = await newClient('hash-test', 'sql', { hashPaths: [code] });
  await tampered.start();
  t('modified MCP code (new hash) gets no lease', !tampered.isUnlocked() && /hash_mismatch/.test(tampered.state().reason), tampered.state());
  tampered.stop();
  await call('/api/policy', { method: 'POST', token, body: { hashEnforce: false } });

  // attacks on the lease
  const key = JSON.parse(fs.readFileSync(path.join(tmp, 'pc-test.key.json'), 'utf8'));
  const { webcrypto } = await import('node:crypto');
  const priv = await webcrypto.subtle.importKey('jwk', key.privateJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const signMsg = async (m) => Buffer.from(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, new TextEncoder().encode(m))).toString('base64url');
  const mk = async (over = {}) => {
    const b = { device: 'pc-test', scope: 'sql', ts: Date.now(), nonce: randomBytes(10).toString('base64url'), hash: '', ...over };
    b.sig = await signMsg(`lease|${b.device}|${b.scope}|${b.ts}|${b.nonce}|${b.hash}`);
    return b;
  };
  await call('/api/switch', { method: 'POST', token, body: { action: 'unlock', scopes: ['sql'], ttl: 60 } });
  const good = await mk();
  r = await call('/api/lease', { method: 'POST', body: good });
  t('manual valid lease request -> 200 + signed token', r.status === 200 && r.data.token?.split('.').length === 3, r);
  r = await call('/api/lease', { method: 'POST', body: good });
  t('replay of the same request rejected', r.status === 403 && r.data.reason === 'replay', r.data);
  r = await call('/api/lease', { method: 'POST', body: { ...(await mk()), sig: Buffer.alloc(64).toString('base64url') } });
  t('wrong signature rejected', r.status === 403 && r.data.reason === 'bad_signature', r.data);
  r = await call('/api/lease', { method: 'POST', body: await mk({ ts: Date.now() - 5 * 60_000 }) });
  t('clock skew (> 60 s) rejected', r.status === 403 && r.data.reason === 'clock_skew', r.data);
  r = await call('/api/lease', { method: 'POST', body: await mk({ scope: 'memory' }) });
  t('request for a locked scope (memory) rejected', r.status === 403 && r.data.reason === 'locked', r.data);
  const forgedScope = await mk();
  r = await call('/api/lease', { method: 'POST', body: { ...forgedScope, scope: 'memory' } });
  t('signature for sql, request for memory -> invalid signature', r.status === 403 && r.data.reason === 'bad_signature', r.data);
  r = await call('/api/lease', { method: 'POST', body: { ...(await mk()), device: 'unknown-device' } });
  t('unknown device rejected', r.status === 403 && r.data.reason === 'device_unknown', r.data);
  // a fake server returns a token signed with the WRONG key: the client must stay locked
  const http = await import('node:http');
  const fakeKey = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const forgedFor = (claims) => {
    const h = Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'JWT' })).toString('base64url');
    const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const sg = sign('sha256', Buffer.from(h + '.' + p), { key: fakeKey.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
    return h + '.' + p + '.' + sg;
  };
  const mock = http.createServer((req, res) => {
    req.resume();
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ token: forgedFor({ iss: 'mcp-switch', sub: 'pc-test', scope: 'sql', exp: Math.floor(Date.now() / 1000) + 300 }), until: Date.now() + 300000 }));
  });
  await new Promise((r) => mock.listen(0, r));
  const forgedClient = createKillSwitch({ url: 'http://localhost:' + mock.address().port, device: 'pc-test', scope: 'sql', keyFile: path.join(tmp, 'pc-test.key.json'), log: () => {} });
  await forgedClient.start();
  t('forged lease (wrong signing key) does not unlock the client', !forgedClient.isUnlocked(), forgedClient.state());
  forgedClient.stop();
  mock.close();

  // device revocation
  const revokeTarget = await newClient('revoke-test', 'sql');
  await revokeTarget.start();
  en = await enrollDevice('revoke-test');
  await call('/api/device/approve', { method: 'POST', token, body: { name: 'revoke-test', fingerprint: en.fp, scopes: ['sql'] } });
  await revokeTarget.refresh();
  t('newly approved device gets a lease', revokeTarget.isUnlocked(), revokeTarget.state());
  r = await call('/api/device/revoke', { method: 'POST', token, body: { name: 'revoke-test' } });
  await revokeTarget.refresh();
  t('revoked device loses its lease', r.status === 200 && !revokeTarget.isUnlocked() && /device_revoked/.test(revokeTarget.state().reason), revokeTarget.state());
  revokeTarget.stop();

  // session: freshness expiry for unlock
  r = await call('/api/switch', { method: 'POST', token: 'neveljaven', body: { action: 'unlock', scopes: ['sql'] } });
  t('unlock with an invalid session rejected', r.status === 401, r.status);

  // audit log
  st = await call('/api/status', { token });
  const actions = st.data.audit.map((a) => a.action);
  t('audit log records unlock, lock, devices, passkeys', ['unlock', 'lock', 'device_approved', 'passkey_added'].every((a) => actions.includes(a)), actions);

  // second passkey, removal, recovery
  const second = new SoftAuth();
  r = await call('/api/reg/begin', { method: 'POST', body: {}, token });
  const f2 = await call('/api/reg/finish', { method: 'POST', body: { challengeId: r.data.challengeId, response: second.create(r.data.options), label: 'second' } });
  t('adding a second passkey from a session', f2.status === 200 && !f2.data.recoveryCode, f2.data);
  st = await call('/api/status', { token });
  t('status: 2 passkeys', st.data.credentials.length === 2, st.data.credentials);
  r = await call('/api/credential/remove', { method: 'POST', token, body: { id: st.data.credentials[1].id } });
  t('passkey removal', r.status === 200, r);
  r = await call('/api/credential/remove', { method: 'POST', token, body: { id: st.data.credentials[0].id } });
  t('the last passkey cannot be removed', r.status === 409, r);

  r = await call('/api/recovery/regenerate', { method: 'POST', token, body: {} });
  t('new recovery code', r.status === 200 && r.data.recoveryCode !== recovery, r.data);
  const oldRecovery = recovery;
  recovery = r.data.recoveryCode;
  r = await call('/api/reg/begin', { method: 'POST', body: {}, headers: { 'x-recovery': oldRecovery } });
  t('the old recovery code no longer works', r.status === 403, r.status);

  // recovery after losing the phone
  await call('/api/switch', { method: 'POST', token, body: { action: 'unlock', scopes: ['sql'], ttl: 60 } });
  await sqlHost.refresh();
  const newPhone = new SoftAuth();
  r = await call('/api/reg/begin', { method: 'POST', body: {}, headers: { 'x-recovery': recovery } });
  t('recovery code allows registering a new passkey', r.status === 200, r);
  const f3 = await call('/api/reg/finish', { method: 'POST', body: { challengeId: r.data.challengeId, response: newPhone.create(r.data.options), label: 'new-phone' } });
  t('recovery: new passkey + new code', f3.status === 200 && f3.data.recoveryCode && f3.data.recoveryCode !== recovery, f3.data);
  st = await call('/api/status', { token });
  t('recovery: the old session is revoked', st.status === 401, st.status);
  const oldLogin = await loginWith(phone);
  t('recovery: the old passkey (lost phone) no longer works', oldLogin.status === 403, oldLogin.data);
  const newLogin = await loginWith(newPhone);
  t('recovery: the new passkey can sign in', newLogin.status === 200, newLogin.data);
  await sqlHost.refresh();
  t('recovery: everything is locked', !sqlHost.isUnlocked(), sqlHost.state());
  token = newLogin.data.token;

  // wrap-up
  for (const c of [sqlHost, memHost, hashed]) c.stop();
  console.log(`\n${ok} PASS, ${bad} FAIL`);
}

main()
  .catch((e) => {
    console.error('E2E error:', e);
    bad += 1;
  })
  .finally(() => {
    if (bad && globalThis.serverLog) console.log(`--- server log (tail):\n${globalThis.serverLog().slice(-2500)}`);
    stopServer();
    fs.rmSync(tmp, { recursive: true, force: true });
    process.exit(bad ? 1 : 0);
  });
