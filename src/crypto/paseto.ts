/**
 * /src/crypto/paseto.ts
 * Real PASETO v4.public (Ed25519 + Pre-Authentication Encoding PAE) token engine
 * built natively on Web Crypto API (Ed25519).
 * Spec: https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version4.md
 */

import { base64UrlToBytes, bytesToBase64Url } from './engine.ts';

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();
const HEADER_V4_PUBLIC = 'v4.public.';
const ED25519_SIG_LEN = 64;

export interface PasetoClaims {
  iss: string;
  sub: string;
  aud?: string;
  exp: string; // ISO-8601
  iat: string; // ISO-8601
  nbf?: string; // ISO-8601
  jti: string;
  [key: string]: unknown;
}

function encodeLe64(value: number): Uint8Array {
  const buf = new ArrayBuffer(8);
  const view = new DataView(buf);
  view.setUint32(0, value >>> 0, true);
  view.setUint32(4, Math.floor(value / 0x1_0000_0000) >>> 0, true);
  return new Uint8Array(buf);
}

/**
 * PASETO Pre-Authentication Encoding (PAE)
 */
export function pae(pieces: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 8;
  for (const p of pieces) total += 8 + p.byteLength;
  const outBuf = new ArrayBuffer(total);
  const out = new Uint8Array(outBuf);
  let offset = 0;
  out.set(encodeLe64(pieces.length), offset);
  offset += 8;
  for (const p of pieces) {
    out.set(encodeLe64(p.byteLength), offset);
    offset += 8;
    out.set(p, offset);
    offset += p.byteLength;
  }
  return out;
}

export async function generatePasetoV4KeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']) as Promise<CryptoKeyPair>;
}

export async function exportPasetoKeyPairJwk(keyPair: CryptoKeyPair): Promise<{
  publicJwk: JsonWebKey;
  privateJwk: JsonWebKey;
}> {
  const [publicJwk, privateJwk] = await Promise.all([
    crypto.subtle.exportKey('jwk', keyPair.publicKey),
    crypto.subtle.exportKey('jwk', keyPair.privateKey),
  ]);
  return { publicJwk, privateJwk };
}

export async function importPasetoKeyPairJwk(
  publicJwk: JsonWebKey,
  privateJwk: JsonWebKey
): Promise<CryptoKeyPair> {
  const [publicKey, privateKey] = await Promise.all([
    crypto.subtle.importKey('jwk', publicJwk, 'Ed25519', true, ['verify']),
    crypto.subtle.importKey('jwk', privateJwk, 'Ed25519', true, ['sign']),
  ]);
  return { publicKey, privateKey };
}

export async function signPasetoV4Public(
  claims: PasetoClaims,
  privateKey: CryptoKey,
  footerObj?: Record<string, unknown>
): Promise<string> {
  const headerBytes = ENCODER.encode(HEADER_V4_PUBLIC);
  const payloadBytes = ENCODER.encode(JSON.stringify(claims));
  const footerBytes = footerObj ? ENCODER.encode(JSON.stringify(footerObj)) : new Uint8Array(0);
  const implicitAssertion = new Uint8Array(0);

  const m2 = pae([headerBytes, payloadBytes, footerBytes, implicitAssertion]);
  const sigBuf = await crypto.subtle.sign('Ed25519', privateKey, m2);
  const sigBytes = new Uint8Array(sigBuf);

  const combined = new Uint8Array(payloadBytes.byteLength + sigBytes.byteLength);
  combined.set(payloadBytes, 0);
  combined.set(sigBytes, payloadBytes.byteLength);

  const body = bytesToBase64Url(combined);
  if (footerBytes.byteLength > 0) {
    return `${HEADER_V4_PUBLIC}${body}.${bytesToBase64Url(footerBytes)}`;
  }
  return `${HEADER_V4_PUBLIC}${body}`;
}

export async function verifyPasetoV4Public<T extends PasetoClaims = PasetoClaims>(
  token: string,
  publicKey: CryptoKey,
  options?: { expectedIssuer?: string; nowMs?: number }
): Promise<{ claims: T; footer: Record<string, unknown> | null }> {
  if (!token.startsWith(HEADER_V4_PUBLIC)) {
    throw new Error('Invalid PASETO header; expected v4.public.');
  }
  const rest = token.slice(HEADER_V4_PUBLIC.length);
  const dotIdx = rest.indexOf('.');
  const bodyPart = dotIdx === -1 ? rest : rest.slice(0, dotIdx);
  const footerPart = dotIdx === -1 ? '' : rest.slice(dotIdx + 1);
  if (footerPart.includes('.')) {
    throw new Error('Malformed PASETO token structure.');
  }

  const combined = base64UrlToBytes(bodyPart);
  if (combined.byteLength <= ED25519_SIG_LEN) {
    throw new Error('PASETO payload too short.');
  }
  const payloadBytes = combined.slice(0, combined.byteLength - ED25519_SIG_LEN);
  const sigBytes = combined.slice(combined.byteLength - ED25519_SIG_LEN);
  const footerBytes = footerPart ? base64UrlToBytes(footerPart) : new Uint8Array(0);
  const headerBytes = ENCODER.encode(HEADER_V4_PUBLIC);

  const m2 = pae([headerBytes, payloadBytes, footerBytes, new Uint8Array(0)]);
  const valid = await crypto.subtle.verify('Ed25519', publicKey, sigBytes, m2);
  if (!valid) {
    throw new Error('Invalid PASETO v4.public Ed25519 signature.');
  }

  const claims = JSON.parse(DECODER.decode(payloadBytes)) as T;
  const nowMs = options?.nowMs ?? Date.now();
  if (claims.exp && Date.parse(claims.exp) <= nowMs) {
    throw new Error('PASETO token has expired.');
  }
  if (claims.nbf && Date.parse(claims.nbf) > nowMs) {
    throw new Error('PASETO token is not yet valid.');
  }
  if (options?.expectedIssuer && claims.iss !== options.expectedIssuer) {
    throw new Error('PASETO issuer mismatch.');
  }

  const footer = footerBytes.byteLength > 0 ? (JSON.parse(DECODER.decode(footerBytes)) as Record<string, unknown>) : null;
  return { claims, footer };
}
