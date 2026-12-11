import { DurableObject } from 'cloudflare:workers';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { publicJwkFromPrivate, signLease, verifyDeviceSignature } from './jwt';
import {
  b64uDecode,
  b64uEncode,
  Env,
  HttpError,
  jwkFingerprint,
  json,
  newRecoveryCode,
  normalizeRecovery,
  randomToken,
  safeEqual,
  Scope,
  SCOPES,
  sha256Hex,
} from './util';

const SESSION_TTL_MS = 5 * 60_000;
const FRESH_AUTH_MS = 120_000;
const CHALLENGE_TTL_MS = 120_000;
const MIN_UNLOCK_S = 60;
const MAX_UNLOCK_S = 12 * 3600;
const SKEW_MS = 60_000;
const NONCE_TTL_MS = 10 * 60_000;
const DEVICE_NAME_RE = /^[a-z0-9][a-z0-9._-]{1,31}$/;
const enc = new TextEncoder();

type Row = Record<string, any>;
type Session = { hash: string; expires: number; uv: number; auth_at: number; cred_id: string | null };

export class SwitchDO extends DurableObject<Env> {
  private rate = new Map<string, { n: number; reset: number }>();
  private bodies = new WeakMap<Request, string>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => this.migrate());
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  // ------------------------------------------------------------------ storage
  private get sql() {
    return this.ctx.storage.sql;
  }
  private all(query: string, ...bindings: unknown[]): Row[] {
    return [...this.sql.exec(query, ...bindings)] as Row[];
  }
  private one(query: string, ...bindings: unknown[]): Row | undefined {
    return this.all(query, ...bindings)[0];
  }
  private run(query: string, ...bindings: unknown[]): void {
    this.sql.exec(query, ...bindings);
  }
  private kvGet(k: string): string | undefined {
    return this.one('SELECT v FROM kv WHERE k = ?', k)?.v as string | undefined;
  }
  private kvSet(k: string, v: string): void {
    this.run('INSERT INTO kv(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v', k, v);
  }

  private migrate(): void {
    const stmts = [
      'CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT)',
      'CREATE TABLE IF NOT EXISTS credentials(id TEXT PRIMARY KEY, public_key TEXT NOT NULL, counter INTEGER NOT NULL, transports TEXT, label TEXT, created INTEGER NOT NULL, last_used INTEGER)',
      'CREATE TABLE IF NOT EXISTS challenges(id TEXT PRIMARY KEY, challenge TEXT NOT NULL, purpose TEXT NOT NULL, expires INTEGER NOT NULL)',
      'CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, expires INTEGER NOT NULL, uv INTEGER NOT NULL, auth_at INTEGER NOT NULL, cred_id TEXT)',
      'CREATE TABLE IF NOT EXISTS state(scope TEXT PRIMARY KEY, until INTEGER NOT NULL DEFAULT 0, updated INTEGER, by TEXT)',
      'CREATE TABLE IF NOT EXISTS devices(name TEXT PRIMARY KEY, public_jwk TEXT NOT NULL, fingerprint TEXT NOT NULL, status TEXT NOT NULL, scopes TEXT, created INTEGER NOT NULL, approved INTEGER, last_seen INTEGER, last_scope TEXT, last_hash TEXT)',
      'CREATE TABLE IF NOT EXISTS hashes(scope TEXT NOT NULL, hash TEXT NOT NULL, label TEXT, approved INTEGER NOT NULL, PRIMARY KEY(scope, hash))',
      'CREATE TABLE IF NOT EXISTS seen_hashes(scope TEXT NOT NULL, hash TEXT NOT NULL, device TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY(scope, hash, device))',
      'CREATE TABLE IF NOT EXISTS nonces(nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL)',
      'CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT, action TEXT NOT NULL, detail TEXT)',
    ];
    for (const s of stmts) this.run(s);
    for (const scope of SCOPES) this.run('INSERT OR IGNORE INTO state(scope, until, updated, by) VALUES(?, 0, ?, ?)', scope, Date.now(), 'init');
  }

  private audit(actor: string, action: string, detail?: unknown): void {
    this.run('INSERT INTO audit(ts, actor, action, detail) VALUES(?, ?, ?, ?)', Date.now(), actor, action, detail === undefined ? null : JSON.stringify(detail));
    this.run('DELETE FROM audit WHERE id <= (SELECT MAX(id) - 500 FROM audit)');
  }

  private notify(title: string, message: string, priority = 3): void {
    const url = this.env.NTFY_URL;
    if (!url) return;
    this.ctx.waitUntil(
      fetch(url, { method: 'POST', headers: { Title: title, Priority: String(priority), Tags: 'lock' }, body: message }).catch(() => undefined),
    );
  }

  private limit(request: Request, bucket: string, max: number, windowMs = 60_000): void {
    const ip = request.headers.get('cf-connecting-ip') ?? 'local';
    const key = `${bucket}:${ip}`;
    const now = Date.now();
    const cur = this.rate.get(key);
    if (!cur || cur.reset < now) {
      this.rate.set(key, { n: 1, reset: now + windowMs });
      return;
    }
    cur.n += 1;
    if (cur.n > max) throw new HttpError(429, 'Too many requests, try again later');
  }

  private async readJson(request: Request): Promise<Row> {
    try {
      const text = this.bodies.get(request) ?? (await request.text());
      if (text.length > 64_000) throw new HttpError(413, 'Request is too large');
      return text ? (JSON.parse(text) as Row) : {};
    } catch (e) {
      if (e instanceof HttpError) throw e;
      throw new HttpError(400, 'Invalid JSON');
    }
  }

  // ------------------------------------------------------------------ state
  private untilOf(scope: string): number {
    return Number(this.one('SELECT until FROM state WHERE scope = ?', scope)?.until ?? 0);
  }

  private setUntil(scopes: Scope[], until: number, by: string): void {
    for (const s of scopes) this.run('UPDATE state SET until = ?, updated = ?, by = ? WHERE scope = ?', until, Date.now(), by, s);
    void this.scheduleAlarm();
  }

  private async scheduleAlarm(): Promise<void> {
    const now = Date.now();
    const next = this.all('SELECT MIN(until) AS u FROM state WHERE until > ?', now)[0]?.u as number | null;
    if (next) await this.ctx.storage.setAlarm(next + 250);
    else await this.ctx.storage.deleteAlarm();
  }

  async alarm(): Promise<void> {
    const now = Date.now();
    const expired = this.all('SELECT scope FROM state WHERE until > 0 AND until <= ?', now).map((r) => r.scope as Scope);
    if (expired.length) {
      for (const s of expired) this.run('UPDATE state SET until = 0, updated = ?, by = ? WHERE scope = ?', now, 'expiry', s);
      this.audit('system', 'expired', expired);
      this.notify('MCP Kill Switch', `Unlock expired: ${expired.join(', ')}`);
      this.broadcast(expired, { type: 'lock', scopes: expired, reason: 'expired' });
    }
    await this.scheduleAlarm();
  }

  private broadcast(scopes: readonly string[], msg: unknown): void {
    const text = JSON.stringify(msg);
    const sent = new Set<WebSocket>();
    for (const scope of scopes) {
      for (const ws of this.ctx.getWebSockets(`scope:${scope}`)) {
        if (sent.has(ws)) continue;
        sent.add(ws);
        try {
          ws.send(text);
        } catch {
          /* connection already closed */
        }
      }
    }
  }

  // ------------------------------------------------------------------ sessions (passkey)
  private async createSession(uv: boolean, credId: string): Promise<string> {
    const token = randomToken(32);
    const now = Date.now();
    this.run('DELETE FROM sessions WHERE expires < ?', now);
    this.run('INSERT INTO sessions(hash, expires, uv, auth_at, cred_id) VALUES(?, ?, ?, ?, ?)', await sha256Hex(token), now + SESSION_TTL_MS, uv ? 1 : 0, now, credId);
    return token;
  }

  private async requireSession(request: Request, opts: { fresh?: boolean } = {}): Promise<Session> {
    const header = request.headers.get('authorization') ?? '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : '';
    if (!token) throw new HttpError(401, 'Sign-in required');
    const s = this.one('SELECT * FROM sessions WHERE hash = ?', await sha256Hex(token)) as Session | undefined;
    const now = Date.now();
    if (!s || s.expires < now) throw new HttpError(401, 'Session expired');
    if (opts.fresh && (!s.uv || now - s.auth_at > FRESH_AUTH_MS)) {
      throw new HttpError(401, 'Fresh verification required (biometrics)', { needReauth: true });
    }
    return s;
  }

  private credentials(): Row[] {
    return this.all('SELECT * FROM credentials ORDER BY created');
  }

  private storeChallenge(challenge: string, purpose: string): string {
    const id = randomToken(16);
    const now = Date.now();
    this.run('DELETE FROM challenges WHERE expires < ?', now);
    this.run('INSERT INTO challenges(id, challenge, purpose, expires) VALUES(?, ?, ?, ?)', id, challenge, purpose, now + CHALLENGE_TTL_MS);
    return id;
  }

  private takeChallenge(id: string, purposePrefix: string): { challenge: string; purpose: string } {
    const row = this.one('SELECT * FROM challenges WHERE id = ?', String(id));
    this.run('DELETE FROM challenges WHERE id = ?', String(id));
    if (!row || row.expires < Date.now() || !String(row.purpose).startsWith(purposePrefix)) throw new HttpError(400, 'Challenge is invalid or expired');
    return { challenge: row.challenge as string, purpose: row.purpose as string };
  }

  private async newRecovery(): Promise<string> {
    const code = newRecoveryCode();
    this.kvSet('recovery_hash', await sha256Hex(normalizeRecovery(code)));
    return code;
  }

  // ------------------------------------------------------------------ routing
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const route = `${request.method} ${url.pathname}`;
    try {
      // Always read the body up front: the runtime raises an error if a handler responds without consuming it.
      if (request.method === 'POST') this.bodies.set(request, await request.text());
      if (url.pathname === '/api/ws' && request.headers.get('upgrade') === 'websocket') return await this.handleWs(request, url);
      switch (route) {
        case 'GET /api/public':
          return json({ enrolled: this.credentials().length > 0, rpID: this.env.RP_ID, panic: Boolean(this.env.PANIC_TOKEN), scopes: SCOPES });
        case 'GET /api/pubkey':
          if (!this.env.LEASE_PRIVATE_JWK) throw new HttpError(503, 'LEASE_PRIVATE_JWK is not set');
          return json(publicJwkFromPrivate(this.env.LEASE_PRIVATE_JWK));
        case 'POST /api/reg/begin':
          return await this.regBegin(request);
        case 'POST /api/reg/finish':
          return await this.regFinish(request);
        case 'POST /api/auth/begin':
          return await this.authBegin(request);
        case 'POST /api/auth/finish':
          return await this.authFinish(request);
        case 'POST /api/logout': {
          const s = await this.requireSession(request);
          this.run('DELETE FROM sessions WHERE hash = ?', s.hash);
          return json({ ok: true });
        }
        case 'GET /api/status':
          return await this.status(request);
        case 'POST /api/switch':
          return await this.switchCmd(request);
        case 'POST /api/panic':
          return await this.panic(request);
        case 'POST /api/device/enroll':
          return await this.deviceEnroll(request);
        case 'POST /api/device/approve':
          return await this.deviceApprove(request);
        case 'POST /api/device/revoke':
          return await this.deviceRevoke(request);
        case 'POST /api/hash/approve':
          return await this.hashApprove(request);
        case 'POST /api/hash/remove':
          return await this.hashRemove(request);
        case 'POST /api/policy':
          return await this.policy(request);
        case 'POST /api/credential/remove':
          return await this.credentialRemove(request);
        case 'POST /api/recovery/regenerate': {
          const s = await this.requireSession(request, { fresh: true });
          const code = await this.newRecovery();
          this.audit('owner', 'recovery_regenerated', { cred: s.cred_id });
          return json({ recoveryCode: code });
        }
        case 'POST /api/lease':
          return await this.lease(request);
        default:
          throw new HttpError(404, 'Not found');
      }
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message, ...e.extra }, e.status);
      console.error('SwitchDO error', e);
      return json({ error: 'Internal error' }, 500);
    }
  }

  // ------------------------------------------------------------------ passkey: registration
  private async regBegin(request: Request): Promise<Response> {
    this.limit(request, 'reg', 10);
    const creds = this.credentials();
    let via: 'token' | 'session' | 'recovery';
    if (creds.length === 0) {
      const t = request.headers.get('x-enroll-token') ?? '';
      if (!this.env.ENROLL_TOKEN || !safeEqual(t, this.env.ENROLL_TOKEN)) throw new HttpError(403, 'Invalid ENROLL_TOKEN');
      via = 'token';
    } else if (request.headers.get('x-recovery')) {
      const stored = this.kvGet('recovery_hash');
      const given = await sha256Hex(normalizeRecovery(request.headers.get('x-recovery') ?? ''));
      if (!stored || !safeEqual(given, stored)) throw new HttpError(403, 'Invalid recovery code');
      via = 'recovery';
    } else {
      await this.requireSession(request, { fresh: true });
      via = 'session';
    }
    const options = await generateRegistrationOptions({
      rpName: this.env.RP_NAME,
      rpID: this.env.RP_ID,
      userName: 'owner',
      userDisplayName: 'Owner',
      userID: enc.encode('owner') as Uint8Array<ArrayBuffer>,
      attestationType: 'none',
      excludeCredentials: via === 'recovery' ? [] : creds.map((c) => ({ id: c.id as string, transports: c.transports ? JSON.parse(c.transports) : undefined })),
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
    });
    return json({ challengeId: this.storeChallenge(options.challenge, `reg:${via}`), options });
  }

  private async regFinish(request: Request): Promise<Response> {
    this.limit(request, 'reg', 10);
    const body = await this.readJson(request);
    const { challenge, purpose } = this.takeChallenge(body.challengeId, 'reg:');
    const via = purpose.slice(4);
    let verification;
    try {
      verification = await verifyRegistrationResponse({
        response: body.response,
        expectedChallenge: challenge,
        expectedOrigin: this.env.ORIGIN,
        expectedRPID: this.env.RP_ID,
        requireUserVerification: true,
      });
    } catch (e) {
      throw new HttpError(400, `Registration failed: ${(e as Error).message}`);
    }
    if (!verification.verified || !verification.registrationInfo) throw new HttpError(400, 'Registration is not valid');
    const { credential } = verification.registrationInfo;

    let recoveryCode: string | undefined;
    const first = this.credentials().length === 0;
    if (via === 'recovery') {
      // Device lost: revoke old keys and sessions, lock everything.
      this.run('DELETE FROM credentials');
      this.run('DELETE FROM sessions');
      this.setUntil([...SCOPES], 0, 'recovery');
      this.broadcast(SCOPES, { type: 'lock', scopes: SCOPES, reason: 'recovery' });
      this.audit('owner', 'recovery_used');
      this.notify('MCP Kill Switch', 'Recovery code used: old keys are revoked, everything is locked.', 5);
    }
    this.run(
      'INSERT INTO credentials(id, public_key, counter, transports, label, created) VALUES(?, ?, ?, ?, ?, ?)',
      credential.id,
      b64uEncode(credential.publicKey),
      credential.counter,
      credential.transports ? JSON.stringify(credential.transports) : null,
      String(body.label ?? 'passkey').slice(0, 40),
      Date.now(),
    );
    if (first || via === 'recovery') recoveryCode = await this.newRecovery();
    this.audit('owner', 'passkey_added', { via, label: body.label });
    this.notify('MCP Kill Switch', `New passkey added (${via}).`, 4);
    return json({ ok: true, recoveryCode });
  }

  // ------------------------------------------------------------------ passkey: sign-in
  private async authBegin(request: Request): Promise<Response> {
    this.limit(request, 'auth', 20);
    const creds = this.credentials();
    if (!creds.length) throw new HttpError(409, 'No passkey registered yet');
    const options = await generateAuthenticationOptions({
      rpID: this.env.RP_ID,
      userVerification: 'required',
      allowCredentials: creds.map((c) => ({ id: c.id as string, transports: c.transports ? JSON.parse(c.transports) : undefined })),
    });
    return json({ challengeId: this.storeChallenge(options.challenge, 'auth'), options });
  }

  private async authFinish(request: Request): Promise<Response> {
    this.limit(request, 'auth', 20);
    const body = await this.readJson(request);
    const { challenge } = this.takeChallenge(body.challengeId, 'auth');
    const cred = this.one('SELECT * FROM credentials WHERE id = ?', String(body.response?.id ?? ''));
    if (!cred) throw new HttpError(403, 'Unknown passkey');
    let verification;
    try {
      verification = await verifyAuthenticationResponse({
        response: body.response,
        expectedChallenge: challenge,
        expectedOrigin: this.env.ORIGIN,
        expectedRPID: this.env.RP_ID,
        credential: {
          id: cred.id as string,
          publicKey: b64uDecode(cred.public_key as string) as Uint8Array<ArrayBuffer>,
          counter: Number(cred.counter),
          transports: cred.transports ? JSON.parse(cred.transports) : undefined,
        },
        requireUserVerification: true,
      });
    } catch (e) {
      this.audit('unknown', 'auth_failed', { error: (e as Error).message });
      throw new HttpError(403, `Sign-in failed: ${(e as Error).message}`);
    }
    if (!verification.verified) throw new HttpError(403, 'Sign-in is not valid');
    this.run('UPDATE credentials SET counter = ?, last_used = ? WHERE id = ?', verification.authenticationInfo.newCounter, Date.now(), cred.id);
    const token = await this.createSession(verification.authenticationInfo.userVerified, cred.id as string);
    this.audit('owner', 'login', { cred: cred.label });
    return json({ token, expiresIn: SESSION_TTL_MS / 1000, uv: verification.authenticationInfo.userVerified });
  }

  // ------------------------------------------------------------------ switch
  private parseScopes(value: unknown): Scope[] {
    const list = Array.isArray(value) && value.length ? value : [...SCOPES];
    const valid = list.filter((s): s is Scope => (SCOPES as readonly string[]).includes(String(s)));
    if (!valid.length) throw new HttpError(400, 'Invalid scope');
    return [...new Set(valid)];
  }

  private async switchCmd(request: Request): Promise<Response> {
    const body = await this.readJson(request);
    const scopes = this.parseScopes(body.scopes);
    if (body.action === 'unlock') {
      const s = await this.requireSession(request, { fresh: true });
      const ttl = Math.min(MAX_UNLOCK_S, Math.max(Number(this.env.MIN_UNLOCK_S) || MIN_UNLOCK_S, Number(body.ttl) || 3600));
      const until = Date.now() + ttl * 1000;
      this.setUntil(scopes, until, 'owner');
      this.audit('owner', 'unlock', { scopes, ttl, cred: s.cred_id });
      this.notify('MCP Kill Switch', `UNLOCKED: ${scopes.join(', ')} for ${Math.round(ttl / 60)} min`);
      this.broadcast(scopes, { type: 'refresh', scopes });
      return json({ ok: true, until, scopes });
    }
    if (body.action === 'lock') {
      await this.requireSession(request);
      this.setUntil(scopes, 0, 'owner');
      this.audit('owner', 'lock', { scopes });
      this.notify('MCP Kill Switch', `LOCKED: ${scopes.join(', ')}`, 4);
      this.broadcast(scopes, { type: 'lock', scopes, reason: 'owner' });
      return json({ ok: true, scopes });
    }
    throw new HttpError(400, 'Invalid action');
  }

  /** Quick lock without biometrics (e.g. a phone shortcut): it only locks, never unlocks. */
  private async panic(request: Request): Promise<Response> {
    this.limit(request, 'panic', 10);
    const given = request.headers.get('x-panic-token') ?? '';
    if (!this.env.PANIC_TOKEN || !safeEqual(given, this.env.PANIC_TOKEN)) throw new HttpError(403, 'Invalid token');
    this.setUntil([...SCOPES], 0, 'panic');
    this.audit('panic', 'lock', { scopes: SCOPES });
    this.notify('MCP Kill Switch', 'PANIC: everything is locked.', 5);
    this.broadcast(SCOPES, { type: 'lock', scopes: SCOPES, reason: 'panic' });
    return json({ ok: true });
  }

  // ------------------------------------------------------------------ devices
  private async deviceEnroll(request: Request): Promise<Response> {
    this.limit(request, 'enroll', 10);
    const body = await this.readJson(request);
    const name = String(body.name ?? '');
    const jwk = body.publicJwk as JsonWebKey | undefined;
    if (!DEVICE_NAME_RE.test(name)) throw new HttpError(400, 'Device name: 2-32 characters (a-z, 0-9, . _ -)');
    if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) throw new HttpError(400, 'Invalid public key (ES256 JWK)');
    const clean = { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
    const fingerprint = await jwkFingerprint(clean);
    const existing = this.one('SELECT * FROM devices WHERE name = ?', name);
    if (existing) {
      if (existing.fingerprint === fingerprint) return json({ status: existing.status, fingerprint });
      if (existing.status !== 'pending') throw new HttpError(409, 'A device with this name already exists: revoke it first');
      this.run('DELETE FROM devices WHERE name = ?', name);
    }
    if (Number(this.one("SELECT COUNT(*) AS n FROM devices WHERE status = 'pending'")?.n) >= 20) throw new HttpError(429, 'Too many pending devices');
    this.run('INSERT INTO devices(name, public_jwk, fingerprint, status, created) VALUES(?, ?, ?, ?, ?)', name, JSON.stringify(clean), fingerprint, 'pending', Date.now());
    this.audit(name, 'device_enroll_pending', { fingerprint });
    this.notify('MCP Kill Switch', `New device awaiting approval: ${name} (${fingerprint})`, 4);
    return json({ status: 'pending', fingerprint });
  }

  private async deviceApprove(request: Request): Promise<Response> {
    await this.requireSession(request, { fresh: true });
    const body = await this.readJson(request);
    const d = this.one('SELECT * FROM devices WHERE name = ?', String(body.name));
    if (!d) throw new HttpError(404, 'Device does not exist');
    if (d.fingerprint !== body.fingerprint) throw new HttpError(409, 'Fingerprint does not match');
    const scopes = this.parseScopes(body.scopes);
    this.run('UPDATE devices SET status = ?, scopes = ?, approved = ? WHERE name = ?', 'approved', JSON.stringify(scopes), Date.now(), d.name);
    this.audit('owner', 'device_approved', { name: d.name, scopes });
    return json({ ok: true });
  }

  private async deviceRevoke(request: Request): Promise<Response> {
    await this.requireSession(request, { fresh: true });
    const body = await this.readJson(request);
    const d = this.one('SELECT * FROM devices WHERE name = ?', String(body.name));
    if (!d) throw new HttpError(404, 'Device does not exist');
    this.run('UPDATE devices SET status = ? WHERE name = ?', 'revoked', d.name);
    for (const ws of this.ctx.getWebSockets(`dev:${d.name}`)) {
      try {
        ws.send(JSON.stringify({ type: 'lock', scopes: SCOPES, reason: 'revoked' }));
        ws.close(4403, 'revoked');
      } catch {
        /* ignore */
      }
    }
    this.audit('owner', 'device_revoked', { name: d.name });
    return json({ ok: true });
  }

  // ------------------------------------------------------------------ code integrity (hashes) and policy
  private async hashApprove(request: Request): Promise<Response> {
    await this.requireSession(request, { fresh: true });
    const body = await this.readJson(request);
    const [scope] = this.parseScopes([body.scope]);
    const hash = String(body.hash ?? '');
    if (!/^[0-9a-f]{64}$/.test(hash)) throw new HttpError(400, 'Hash must be SHA-256 (hex)');
    this.run(
      'INSERT INTO hashes(scope, hash, label, approved) VALUES(?, ?, ?, ?) ON CONFLICT(scope, hash) DO UPDATE SET label = excluded.label, approved = excluded.approved',
      scope,
      hash,
      String(body.label ?? '').slice(0, 60),
      Date.now(),
    );
    this.audit('owner', 'hash_approved', { scope, hash: hash.slice(0, 12), label: body.label });
    return json({ ok: true });
  }

  private async hashRemove(request: Request): Promise<Response> {
    await this.requireSession(request, { fresh: true });
    const body = await this.readJson(request);
    this.run('DELETE FROM hashes WHERE scope = ? AND hash = ?', String(body.scope), String(body.hash));
    this.audit('owner', 'hash_removed', { scope: body.scope, hash: String(body.hash).slice(0, 12) });
    return json({ ok: true });
  }

  private async policy(request: Request): Promise<Response> {
    await this.requireSession(request, { fresh: true });
    const body = await this.readJson(request);
    this.kvSet('hash_enforce', body.hashEnforce ? '1' : '0');
    this.audit('owner', 'policy', { hashEnforce: Boolean(body.hashEnforce) });
    return json({ ok: true });
  }

  private async credentialRemove(request: Request): Promise<Response> {
    await this.requireSession(request, { fresh: true });
    const body = await this.readJson(request);
    if (this.credentials().length <= 1) throw new HttpError(409, 'The last passkey cannot be removed');
    this.run('DELETE FROM credentials WHERE id = ?', String(body.id));
    this.audit('owner', 'passkey_removed', { id: String(body.id).slice(0, 8) });
    return json({ ok: true });
  }

  // ------------------------------------------------------------------ status for the PWA
  private async status(request: Request): Promise<Response> {
    await this.requireSession(request);
    const now = Date.now();
    const state = Object.fromEntries(SCOPES.map((s) => [s, { until: this.untilOf(s), locked: this.untilOf(s) <= now }]));
    const clients: Record<string, number> = {};
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment() as { device?: string } | null;
      if (att?.device) clients[att.device] = (clients[att.device] ?? 0) + 1;
    }
    return json({
      now,
      state,
      hashEnforce: this.kvGet('hash_enforce') === '1',
      devices: this.all('SELECT name, fingerprint, status, scopes, created, approved, last_seen, last_scope, last_hash FROM devices ORDER BY created').map((d) => ({
        ...d,
        scopes: d.scopes ? JSON.parse(d.scopes) : [],
        connected: clients[d.name] ?? 0,
      })),
      hashes: this.all('SELECT scope, hash, label, approved FROM hashes ORDER BY scope, approved'),
      seenHashes: this.all('SELECT scope, hash, device, last_seen FROM seen_hashes ORDER BY last_seen DESC LIMIT 60'),
      credentials: this.credentials().map((c) => ({ id: c.id, label: c.label, created: c.created, last_used: c.last_used })),
      audit: this.all('SELECT ts, actor, action, detail FROM audit ORDER BY id DESC LIMIT 60'),
    });
  }

  // ------------------------------------------------------------------ lease (clients)
  private async verifyDeviceRequest(prefix: string, p: { device: string; scope: string; ts: number; nonce: string; hash: string; sig: string }): Promise<Row> {
    if (!DEVICE_NAME_RE.test(p.device) || !(SCOPES as readonly string[]).includes(p.scope)) throw new HttpError(403, 'Invalid request', { locked: true, reason: 'bad_request' });
    const d = this.one('SELECT * FROM devices WHERE name = ?', p.device);
    if (!d) throw new HttpError(403, 'Device is not registered', { locked: true, reason: 'device_unknown' });
    if (d.status !== 'approved') throw new HttpError(403, `Device is not approved (${d.status})`, { locked: true, reason: `device_${d.status}` });
    const allowed: string[] = d.scopes ? JSON.parse(d.scopes) : [];
    if (!allowed.includes(p.scope)) throw new HttpError(403, 'Device does not have this scope', { locked: true, reason: 'scope_denied' });
    const now = Date.now();
    if (!Number.isFinite(p.ts) || Math.abs(now - p.ts) > SKEW_MS) throw new HttpError(403, 'Device clock differs too much', { locked: true, reason: 'clock_skew', serverTime: now });
    if (!/^[A-Za-z0-9_-]{8,64}$/.test(p.nonce)) throw new HttpError(403, 'Invalid nonce', { locked: true, reason: 'bad_request' });
    const ok = await verifyDeviceSignature(JSON.parse(d.public_jwk), `${prefix}|${p.device}|${p.scope}|${p.ts}|${p.nonce}|${p.hash}`, p.sig);
    if (!ok) throw new HttpError(403, 'Invalid signature', { locked: true, reason: 'bad_signature' });
    this.run('DELETE FROM nonces WHERE expires < ?', now);
    if (this.one('SELECT 1 AS x FROM nonces WHERE nonce = ?', p.nonce)) throw new HttpError(403, 'Request replay', { locked: true, reason: 'replay' });
    this.run('INSERT INTO nonces(nonce, expires) VALUES(?, ?)', p.nonce, now + NONCE_TTL_MS);
    return d;
  }

  private async lease(request: Request): Promise<Response> {
    this.limit(request, 'lease', 240);
    const b = await this.readJson(request);
    const p = { device: String(b.device ?? ''), scope: String(b.scope ?? ''), ts: Number(b.ts), nonce: String(b.nonce ?? ''), hash: String(b.hash ?? ''), sig: String(b.sig ?? '') };
    const d = await this.verifyDeviceRequest('lease', p);
    const now = Date.now();
    this.run('UPDATE devices SET last_seen = ?, last_scope = ?, last_hash = ? WHERE name = ?', now, p.scope, p.hash || null, d.name);
    if (p.hash) {
      this.run(
        'INSERT INTO seen_hashes(scope, hash, device, first_seen, last_seen) VALUES(?, ?, ?, ?, ?) ON CONFLICT(scope, hash, device) DO UPDATE SET last_seen = excluded.last_seen',
        p.scope,
        p.hash,
        d.name,
        now,
        now,
      );
    }
    if (this.kvGet('hash_enforce') === '1') {
      const approved = p.hash && this.one('SELECT 1 AS x FROM hashes WHERE scope = ? AND hash = ?', p.scope, p.hash);
      if (!approved) {
        this.audit(d.name as string, 'lease_denied_hash', { scope: p.scope, hash: p.hash.slice(0, 12) });
        throw new HttpError(403, 'MCP code is not approved (hash)', { locked: true, reason: 'hash_mismatch', hash: p.hash });
      }
    }
    const until = this.untilOf(p.scope);
    if (until <= now) throw new HttpError(403, 'Locked', { locked: true, reason: 'locked' });
    if (!this.env.LEASE_PRIVATE_JWK) throw new HttpError(503, 'LEASE_PRIVATE_JWK is not set', { locked: true, reason: 'server_misconfigured' });
    const ttl = Math.max(30, Number(this.env.LEASE_TTL_S) || 300) * 1000;
    const exp = Math.min(now + ttl, until);
    const token = await signLease(this.env.LEASE_PRIVATE_JWK, {
      iss: 'mcp-switch',
      sub: d.name,
      scope: p.scope,
      iat: Math.floor(now / 1000),
      exp: Math.floor(exp / 1000),
      jti: randomToken(8),
    });
    return json({ token, exp: Math.floor(exp / 1000), until, serverTime: now });
  }

  // ------------------------------------------------------------------ WebSocket (instant lock)
  private async handleWs(request: Request, url: URL): Promise<Response> {
    this.limit(request, 'ws', 60);
    const q = url.searchParams;
    const p = { device: q.get('device') ?? '', scope: q.get('scope') ?? '', ts: Number(q.get('ts')), nonce: q.get('nonce') ?? '', hash: '', sig: q.get('sig') ?? '' };
    const d = await this.verifyDeviceRequest('ws', p);
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
    this.ctx.acceptWebSocket(server, [`dev:${d.name}`, `scope:${p.scope}`]);
    server.serializeAttachment({ device: d.name, scope: p.scope });
    server.send(JSON.stringify({ type: 'hello', locked: this.untilOf(p.scope) <= Date.now() }));
    return new Response(null, { status: 101, webSocket: client });
  }

  webSocketMessage(_ws: WebSocket, _message: string | ArrayBuffer): void {
    // clients only send "ping" (auto-reply "pong"); other messages are ignored
  }

  webSocketClose(ws: WebSocket, code: number): void {
    try {
      ws.close(code >= 1000 && code < 5000 && code !== 1005 && code !== 1006 ? code : 1000);
    } catch {
      /* already closed */
    }
  }
}
