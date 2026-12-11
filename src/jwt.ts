import { b64uDecode, b64uEncode } from './util';

const enc = new TextEncoder();
const P256 = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const SIGN = { name: 'ECDSA', hash: 'SHA-256' } as const;

let cachedPrivate: { raw: string; key: CryptoKey; kid: string } | null = null;

/** Signs a JWS (ES256, compact). The signature is raw r||s, as JWS requires. */
export async function signLease(privateJwkJson: string, claims: Record<string, unknown>): Promise<string> {
  if (!cachedPrivate || cachedPrivate.raw !== privateJwkJson) {
    const jwk = JSON.parse(privateJwkJson) as JsonWebKey & { kid?: string };
    const key = await crypto.subtle.importKey('jwk', jwk, P256, false, ['sign']);
    cachedPrivate = { raw: privateJwkJson, key, kid: jwk.kid ?? '' };
  }
  const header = b64uEncode(enc.encode(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid: cachedPrivate.kid })));
  const payload = b64uEncode(enc.encode(JSON.stringify(claims)));
  const sig = await crypto.subtle.sign(SIGN, cachedPrivate.key, enc.encode(`${header}.${payload}`));
  return `${header}.${payload}.${b64uEncode(sig)}`;
}

export function publicJwkFromPrivate(privateJwkJson: string): JsonWebKey {
  const { d: _d, key_ops: _k, ext: _e, ...pub } = JSON.parse(privateJwkJson) as JsonWebKey;
  return { ...pub, key_ops: ['verify'], ext: true };
}

/** Verifies a device signature (raw r||s) over a string. */
export async function verifyDeviceSignature(publicJwk: JsonWebKey, message: string, sigB64u: string): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey('jwk', publicJwk, P256, false, ['verify']);
    return await crypto.subtle.verify(SIGN, key, b64uDecode(sigB64u), enc.encode(message));
  } catch {
    return false;
  }
}
