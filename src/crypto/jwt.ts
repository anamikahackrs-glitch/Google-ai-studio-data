/**
 * /src/crypto/jwt.ts
 * Real ECDSA P-256 (ES256) JWT signing, verification, and JWK export
 * via Web Crypto API for short-lived SSO access tokens (5–15 min TTL).
 */

import { base64UrlToBytes, bytesToBase64Url } from './engine.ts';

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();

export interface JwtClaims {
  iss: string;
  sub: string;
  aud: string;
  jti: string;
  iat: number;
  exp: number;
  email?: string;
  scope?: string;
  amr?: string[];
  acr?: string;
  [key: string]: unknown;
}

export async function generateEs256KeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
}

export async function exportPublicJwk(
  publicKey: CryptoKey,
  kid = 'keystone-es256-1'
): Promise<JsonWebKey & { kid: string; alg: string; use: string }> {
  const jwk = await crypto.subtle.exportKey('jwk', publicKey);
  return {
    ...jwk,
    kid,
    alg: 'ES256',
    use: 'sig',
  };
}

export async function signEs256Jwt(
  claims: JwtClaims,
  privateKey: CryptoKey,
  kid = 'keystone-es256-1'
): Promise<string> {
  const header = { alg: 'ES256', typ: 'JWT', kid };
  const encHeader = bytesToBase64Url(ENCODER.encode(JSON.stringify(header)));
  const encPayload = bytesToBase64Url(ENCODER.encode(JSON.stringify(claims)));
  const signingInput = `${encHeader}.${encPayload}`;
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    ENCODER.encode(signingInput)
  );
  return `${signingInput}.${bytesToBase64Url(new Uint8Array(sig))}`;
}

export async function verifyEs256Jwt(
  token: string,
  publicKey: CryptoKey,
  options?: { expectedIssuer?: string; nowEpochSec?: number }
): Promise<{ valid: boolean; claims: JwtClaims | null; error?: string }> {
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, claims: null, error: 'Malformed JWT structure.' };
  }
  const [encHeader, encPayload, encSig] = parts;
  try {
    const header = JSON.parse(DECODER.decode(base64UrlToBytes(encHeader))) as { alg?: string };
    if (header.alg !== 'ES256') {
      return { valid: false, claims: null, error: 'Unsupported signing algorithm.' };
    }
    const sigValid = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      base64UrlToBytes(encSig),
      ENCODER.encode(`${encHeader}.${encPayload}`)
    );
    if (!sigValid) {
      return { valid: false, claims: null, error: 'Invalid JWT signature.' };
    }
    const claims = JSON.parse(DECODER.decode(base64UrlToBytes(encPayload))) as JwtClaims;
    const now = options?.nowEpochSec ?? Math.floor(Date.now() / 1000);
    if (typeof claims.exp !== 'number' || claims.exp <= now) {
      return { valid: false, claims, error: 'JWT access token has expired.' };
    }
    if (options?.expectedIssuer && claims.iss !== options.expectedIssuer) {
      return { valid: false, claims, error: 'JWT issuer mismatch.' };
    }
    return { valid: true, claims };
  } catch {
    return { valid: false, claims: null, error: 'Failed to decode JWT token.' };
  }
}
