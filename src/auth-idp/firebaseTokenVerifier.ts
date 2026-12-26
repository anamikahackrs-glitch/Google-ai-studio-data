/**
 * /src/auth-idp/firebaseTokenVerifier.ts
 * Verifies real Firebase Auth RS256 ID Tokens on the server using Google's public JWKs
 * and Web Crypto API (no service-account private keys required).
 */

import type { NextFunction, Request, Response } from 'express';
import { base64UrlToBytes } from '../crypto/engine.ts';
import type { GovernanceRole } from '../compliance/governance.ts';

const GOOGLE_JWKS_URL =
  'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();

export interface VerifiedFirebaseUser {
  uid: string;
  email: string;
  emailVerified: boolean;
  name?: string;
  role?: string;
  issuedAt: number;
  expiresAt: number;
}

export interface AuthedRequest extends Request {
  authUser?: VerifiedFirebaseUser;
  authRoles?: GovernanceRole[];
}

interface JwkCache {
  keys: Map<string, JsonWebKey>;
  expiresAtMs: number;
}

const defaultCache: JwkCache = {
  keys: new Map(),
  expiresAtMs: 0,
};

function parseMaxAgeSeconds(cacheControl: string | null): number {
  if (!cacheControl) return 3600;
  const match = cacheControl.match(/max-age=(\d+)/i);
  return match ? Math.max(60, Math.min(86400, Number(match[1]))) : 3600;
}

async function fetchGooglePublicJwks(forceRefresh = false): Promise<Map<string, JsonWebKey>> {
  const now = Date.now();
  if (!forceRefresh && defaultCache.keys.size > 0 && now < defaultCache.expiresAtMs) {
    return defaultCache.keys;
  }
  const res = await fetch(GOOGLE_JWKS_URL);
  if (!res.ok) {
    throw new Error(`Unable to fetch Firebase public signing keys (${res.status}).`);
  }
  const data = (await res.json()) as { keys?: (JsonWebKey & { kid?: string })[] };
  const map = new Map<string, JsonWebKey>();
  for (const jwk of data.keys ?? []) {
    if (jwk.kid) map.set(jwk.kid, jwk);
  }
  const maxAge = parseMaxAgeSeconds(res.headers.get('cache-control'));
  defaultCache.keys = map;
  defaultCache.expiresAtMs = now + maxAge * 1000;
  return map;
}

export async function verifyFirebaseIdToken(
  token: string,
  options: {
    projectId: string;
    jwkByKid?: Map<string, JsonWebKey>;
    nowMs?: number;
  }
): Promise<VerifiedFirebaseUser> {
  const parts = token.trim().split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed Firebase ID token.');
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(DECODER.decode(base64UrlToBytes(headerB64))) as {
    alg?: string;
    kid?: string;
  };
  if (header.alg !== 'RS256' || !header.kid) {
    throw new Error('Unsupported token algorithm or missing key ID.');
  }

  let jwk: JsonWebKey | undefined;
  if (options.jwkByKid) {
    jwk = options.jwkByKid.get(header.kid);
  } else {
    let keys = await fetchGooglePublicJwks(false);
    jwk = keys.get(header.kid);
    if (!jwk) {
      keys = await fetchGooglePublicJwks(true);
      jwk = keys.get(header.kid);
    }
  }
  if (!jwk) {
    throw new Error('Unknown Firebase signing key ID.');
  }

  const publicKey = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify']
  );

  const sigValid = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    publicKey,
    base64UrlToBytes(sigB64),
    ENCODER.encode(`${headerB64}.${payloadB64}`)
  );
  if (!sigValid) {
    throw new Error('Invalid Firebase ID token signature.');
  }

  const payload = JSON.parse(DECODER.decode(base64UrlToBytes(payloadB64))) as Record<string, unknown>;
  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const expectedIssuer = `https://securetoken.google.com/${options.projectId}`;

  if (payload.iss !== expectedIssuer) {
    throw new Error('Firebase token issuer mismatch.');
  }
  if (payload.aud !== options.projectId) {
    throw new Error('Firebase token audience mismatch.');
  }
  if (typeof payload.sub !== 'string' || !payload.sub.trim() || payload.sub.length > 128) {
    throw new Error('Invalid Firebase token subject.');
  }
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw new Error('Firebase ID token has expired.');
  }
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 60) {
    throw new Error('Firebase ID token issued-at timestamp is invalid.');
  }

  return {
    uid: payload.sub,
    email: typeof payload.email === 'string' ? payload.email : '',
    emailVerified: payload.email_verified === true,
    name: typeof payload.name === 'string' ? payload.name : undefined,
    role: typeof payload.role === 'string' ? payload.role : undefined,
    issuedAt: payload.iat,
    expiresAt: payload.exp,
  };
}

export function extractBearerToken(req: Request): string | null {
  const header = req.get('authorization') || '';
  if (!header.toLowerCase().startsWith('bearer ')) return null;
  const token = header.slice(7).trim();
  return token || null;
}

export function createFirebaseAuthMiddleware(params: {
  projectId: string;
  adminEmail: string;
  roleCatalog: Record<string, GovernanceRole>;
  getUserRoleKeys: (uid: string) => string[];
  required?: boolean;
}) {
  const required = params.required ?? true;
  return async (req: AuthedRequest, res: Response, next: NextFunction) => {
    const token = extractBearerToken(req);
    if (!token) {
      if (required) {
        res.status(401).json({ error: 'Authentication required. Sign in and provide a Bearer ID token.' });
        return;
      }
      next();
      return;
    }

    try {
      const user = await verifyFirebaseIdToken(token, { projectId: params.projectId });
      req.authUser = user;

      const assigned = new Set<string>();
      if (user.emailVerified && user.email.toLowerCase() === params.adminEmail.toLowerCase()) {
        assigned.add('security_admin');
      }
      if (user.role && params.roleCatalog[user.role]) {
        assigned.add(user.role);
      }
      for (const rk of params.getUserRoleKeys(user.uid)) {
        if (params.roleCatalog[rk]) assigned.add(rk);
      }
      // Verified signed-in users default to standard workspace member permissions
      if (assigned.size === 0 && user.emailVerified) {
        assigned.add('member');
      }
      req.authRoles = Array.from(assigned)
        .map((k) => params.roleCatalog[k])
        .filter((r): r is GovernanceRole => Boolean(r));
      next();
    } catch (err) {
      if (required) {
        res.status(401).json({ error: err instanceof Error ? err.message : 'Invalid authentication token.' });
        return;
      }
      next();
    }
  };
}
