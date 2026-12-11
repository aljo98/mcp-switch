export interface Env {
  SWITCH: DurableObjectNamespace;
  RP_ID: string;
  ORIGIN: string;
  RP_NAME: string;
  LEASE_TTL_S: string;
  MIN_UNLOCK_S?: string; // tests only (default 60)
  // secrets
  ENROLL_TOKEN?: string;
  LEASE_PRIVATE_JWK?: string;
  PANIC_TOKEN?: string;
  NTFY_URL?: string;
}

export const SCOPES = ['sql', 'memory'] as const;
export type Scope = (typeof SCOPES)[number];

export class HttpError extends Error {
  constructor(
    public status: number,
    message: string,
    public extra: Record<string, unknown> = {},
  ) {
    super(message);
  }
}

const enc = new TextEncoder();

export function b64uEncode(bytes: ArrayBuffer | Uint8Array): string {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = '';
  for (const b of u8) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64uDecode(s: string): Uint8Array {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', typeof data === 'string' ? enc.encode(data) : data);
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function randomToken(bytes = 32): string {
  return b64uEncode(crypto.getRandomValues(new Uint8Array(bytes)));
}

/** Constant-time comparison (for tokens). */
export function safeEqual(a: string, b: string): boolean {
  const ea = enc.encode(a);
  const eb = enc.encode(b);
  let diff = ea.length ^ eb.length;
  const n = Math.max(ea.length, eb.length);
  for (let i = 0; i < n; i += 1) diff |= (ea[i] ?? 0) ^ (eb[i] ?? 0);
  return diff === 0;
}

export function json(data: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers },
  });
}

/** Recovery code: 5 groups of 5 characters (no ambiguous characters). */
export function newRecoveryCode(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = crypto.getRandomValues(new Uint8Array(25));
  const chars = [...bytes].map((b) => alphabet[b % alphabet.length]);
  return [0, 5, 10, 15, 20].map((i) => chars.slice(i, i + 5).join('')).join('-');
}

export const normalizeRecovery = (code: string) => code.toUpperCase().replace(/[^A-Z0-9]/g, '');

/** Fingerprint of a device public key (to compare on the phone and in the CLI). */
export async function jwkFingerprint(jwk: { crv?: string; kty?: string; x?: string; y?: string }): Promise<string> {
  const hex = await sha256Hex(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }));
  return hex.slice(0, 16).replace(/(.{4})/g, '$1-').replace(/-$/, '');
}
