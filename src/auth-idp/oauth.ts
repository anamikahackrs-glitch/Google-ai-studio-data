/**
 * /src/auth-idp/oauth.ts
 * OAuth 2.1 + OpenID Connect (OIDC) PKCE (S256), Short-Lived JWT Issuance (10 min),
 * Rotating Refresh Token Families with Replay Detection, and Real-Time Revocation Blocklist.
 */

import { bytesToBase64Url, sha256Base64Url, sha256Hex } from '../crypto/engine.ts';
import { signEs256Jwt, verifyEs256Jwt, type JwtClaims } from '../crypto/jwt.ts';
import { signPasetoV4Public, verifyPasetoV4Public } from '../crypto/paseto.ts';

export interface PkcePair {
  verifier: string;
  challenge: string;
  method: 'S256';
}

export async function generatePkcePair(): Promise<PkcePair> {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const verifier = bytesToBase64Url(bytes);
  const challenge = await sha256Base64Url(verifier);
  return { verifier, challenge, method: 'S256' };
}

export async function verifyPkceS256(verifier: string, challenge: string): Promise<boolean> {
  if (!verifier || verifier.length < 43 || verifier.length > 128) return false;
  const computed = await sha256Base64Url(verifier);
  return computed === challenge;
}

export interface AuthCodeRecord {
  code: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
  subject: string;
  email: string;
  scopes: string[];
  state?: string;
  nonce?: string;
  tokenFormat?: 'jwt' | 'paseto';
  expiresAt: number;
  used: boolean;
}

export interface RefreshTokenRecord {
  tokenHash: string;
  familyId: string;
  subject: string;
  email: string;
  clientId: string;
  scopes: string[];
  expiresAt: number;
  rotated: boolean;
  revoked: boolean;
}

export class OidcAuthorizationEngine {
  private readonly authCodes = new Map<string, AuthCodeRecord>();
  private readonly refreshTokens = new Map<string, RefreshTokenRecord>();
  private readonly revokedJtis = new Set<string>();
  private readonly revokedSubjects = new Set<string>();
  private readonly issuer: string;
  private readonly accessTokenTtlSec: number;
  private readonly refreshTokenTtlSec: number;
  private readonly privateKey: CryptoKey;
  private readonly publicKey: CryptoKey;
  private readonly pasetoPrivateKey?: CryptoKey;
  private readonly pasetoPublicKey?: CryptoKey;

  constructor(params: {
    issuer: string;
    privateKey: CryptoKey;
    publicKey: CryptoKey;
    pasetoPrivateKey?: CryptoKey;
    pasetoPublicKey?: CryptoKey;
    accessTokenTtlSec?: number; // Default 10 minutes (within 5–15 min spec)
    refreshTokenTtlSec?: number;
  }) {
    this.issuer = params.issuer;
    this.privateKey = params.privateKey;
    this.publicKey = params.publicKey;
    this.pasetoPrivateKey = params.pasetoPrivateKey;
    this.pasetoPublicKey = params.pasetoPublicKey;
    this.accessTokenTtlSec = params.accessTokenTtlSec ?? 600;
    this.refreshTokenTtlSec = params.refreshTokenTtlSec ?? 7 * 86400;
  }

  exportState(): {
    revokedJtis: string[];
    revokedSubjects: Record<string, number>;
    refreshTokens: RefreshTokenRecord[];
    revokedFamilies: string[];
  } {
    const revokedSubjectsObj: Record<string, number> = {};
    for (const sub of this.revokedSubjects) {
      revokedSubjectsObj[sub] = Date.now();
    }
    const revokedFamilies = new Set<string>();
    for (const rt of this.refreshTokens.values()) {
      if (rt.revoked) revokedFamilies.add(rt.familyId);
    }
    return {
      revokedJtis: Array.from(this.revokedJtis),
      revokedSubjects: revokedSubjectsObj,
      refreshTokens: Array.from(this.refreshTokens.values()).map((r) => ({ ...r, scopes: [...r.scopes] })),
      revokedFamilies: Array.from(revokedFamilies),
    };
  }

  importState(state: {
    revokedJtis?: string[];
    revokedSubjects?: Record<string, number>;
    refreshTokens?: RefreshTokenRecord[];
    revokedFamilies?: string[];
  }): void {
    this.revokedJtis.clear();
    for (const j of state.revokedJtis ?? []) this.revokedJtis.add(j);
    this.revokedSubjects.clear();
    for (const sub of Object.keys(state.revokedSubjects ?? {})) this.revokedSubjects.add(sub);
    this.refreshTokens.clear();
    const revFam = new Set(state.revokedFamilies ?? []);
    for (const rt of state.refreshTokens ?? []) {
      this.refreshTokens.set(rt.tokenHash, {
        ...rt,
        scopes: [...rt.scopes],
        revoked: rt.revoked || revFam.has(rt.familyId),
      });
    }
  }

  private randomToken(prefix: string): string {
    const bytes = new Uint8Array(24);
    crypto.getRandomValues(bytes);
    return `${prefix}_${bytesToBase64Url(bytes)}`;
  }

  issueAuthorizationCode(params: {
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    codeChallengeMethod: string;
    subject: string;
    email: string;
    scopes: string[];
    state?: string;
    nonce?: string;
    tokenFormat?: 'jwt' | 'paseto';
  }): AuthCodeRecord {
    if (params.codeChallengeMethod !== 'S256') {
      throw new Error('OAuth 2.1 requires PKCE code_challenge_method=S256.');
    }
    if (!params.codeChallenge || params.codeChallenge.length < 32) {
      throw new Error('Invalid PKCE code_challenge.');
    }
    const code = this.randomToken('ac');
    const record: AuthCodeRecord = {
      code,
      clientId: params.clientId,
      redirectUri: params.redirectUri,
      codeChallenge: params.codeChallenge,
      codeChallengeMethod: 'S256',
      subject: params.subject,
      email: params.email,
      scopes: params.scopes,
      state: params.state,
      nonce: params.nonce,
      tokenFormat: params.tokenFormat ?? 'jwt',
      expiresAt: Date.now() + 5 * 60_000,
      used: false,
    };
    this.authCodes.set(code, record);
    return record;
  }

  private async mintTokenPair(params: {
    subject: string;
    email: string;
    clientId: string;
    scopes: string[];
    familyId?: string;
    amr?: string[];
    nonce?: string;
    tokenFormat?: 'jwt' | 'paseto';
  }) {
    const now = Math.floor(Date.now() / 1000);
    const jti = this.randomToken('jti');
    const claims: JwtClaims = {
      iss: this.issuer,
      sub: params.subject,
      aud: params.clientId,
      jti,
      iat: now,
      exp: now + this.accessTokenTtlSec,
      email: params.email,
      scope: params.scopes.join(' '),
      amr: params.amr ?? ['hwk', 'user_presence'],
      acr: 'urn:keystone:biometric:zero-knowledge',
    };

    const usePaseto = params.tokenFormat === 'paseto' && Boolean(this.pasetoPrivateKey);
    const accessToken = usePaseto
      ? await signPasetoV4Public(
          {
            iss: this.issuer,
            sub: params.subject,
            aud: params.clientId,
            jti,
            iat: new Date(now * 1000).toISOString(),
            exp: new Date((now + this.accessTokenTtlSec) * 1000).toISOString(),
            email: params.email,
            scope: params.scopes.join(' '),
            amr: claims.amr,
          },
          this.pasetoPrivateKey!,
          { kid: 'keystone-paseto-v4-1' }
        )
      : await signEs256Jwt(claims, this.privateKey);

    let idToken: string | undefined;
    if (params.scopes.includes('openid')) {
      const atHash = (await sha256Base64Url(accessToken)).slice(0, 22);
      const idClaims: JwtClaims = {
        iss: this.issuer,
        sub: params.subject,
        aud: params.clientId,
        jti: this.randomToken('idt'),
        iat: now,
        exp: now + this.accessTokenTtlSec,
        email: params.email,
        email_verified: true,
        at_hash: atHash,
        ...(params.nonce ? { nonce: params.nonce } : {}),
        amr: claims.amr,
        acr: claims.acr,
      };
      idToken = await signEs256Jwt(idClaims, this.privateKey);
    }

    const rawRefresh = this.randomToken('rt');
    const tokenHash = await sha256Hex(rawRefresh);
    const familyId = params.familyId ?? this.randomToken('fam');

    this.refreshTokens.set(tokenHash, {
      tokenHash,
      familyId,
      subject: params.subject,
      email: params.email,
      clientId: params.clientId,
      scopes: params.scopes,
      expiresAt: Date.now() + this.refreshTokenTtlSec * 1000,
      rotated: false,
      revoked: false,
    });

    return {
      token_type: 'Bearer' as const,
      token_format: usePaseto ? ('paseto_v4_public' as const) : ('jwt_es256' as const),
      access_token: accessToken,
      ...(idToken ? { id_token: idToken } : {}),
      refresh_token: rawRefresh,
      expires_in: this.accessTokenTtlSec,
      scope: params.scopes.join(' '),
      jti,
      family_id: familyId,
    };
  }

  async exchangeAuthorizationCode(params: {
    code: string;
    clientId: string;
    redirectUri: string;
    codeVerifier: string;
  }) {
    const record = this.authCodes.get(params.code);
    if (!record) throw new Error('Invalid authorization code.');
    if (record.used) throw new Error('Authorization code has already been redeemed.');
    if (record.expiresAt <= Date.now()) throw new Error('Authorization code has expired.');
    if (record.clientId !== params.clientId || record.redirectUri !== params.redirectUri) {
      throw new Error('Client ID or redirect URI mismatch.');
    }
    const pkceOk = await verifyPkceS256(params.codeVerifier, record.codeChallenge);
    if (!pkceOk) {
      throw new Error('PKCE S256 verification failed.');
    }
    record.used = true;
    this.revokedSubjects.delete(record.subject);
    return this.mintTokenPair({
      subject: record.subject,
      email: record.email,
      clientId: record.clientId,
      scopes: record.scopes,
      nonce: record.nonce,
      tokenFormat: record.tokenFormat,
    });
  }

  async rotateRefreshToken(rawRefreshToken: string) {
    const hash = await sha256Hex(rawRefreshToken);
    const record = this.refreshTokens.get(hash);
    if (!record) {
      throw new Error('Invalid refresh token.');
    }
    if (record.revoked) {
      throw new Error('Refresh token family has been revoked.');
    }
    // Replay detection: reusing an already-rotated token revokes the entire family!
    if (record.rotated) {
      this.revokeFamily(record.familyId);
      throw new Error('Refresh token replay detected; entire token family revoked.');
    }
    if (record.expiresAt <= Date.now()) {
      throw new Error('Refresh token expired.');
    }

    record.rotated = true;
    return this.mintTokenPair({
      subject: record.subject,
      email: record.email,
      clientId: record.clientId,
      scopes: record.scopes,
      familyId: record.familyId,
    });
  }

  revokeFamily(familyId: string): number {
    let count = 0;
    for (const rt of this.refreshTokens.values()) {
      if (rt.familyId === familyId && !rt.revoked) {
        rt.revoked = true;
        count += 1;
      }
    }
    return count;
  }

  revokeJti(jti: string): void {
    this.revokedJtis.add(jti);
  }

  revokeAllForSubject(subject: string): number {
    this.revokedSubjects.add(subject);
    let count = 0;
    for (const rt of this.refreshTokens.values()) {
      if (rt.subject === subject && !rt.revoked) {
        rt.revoked = true;
        count += 1;
      }
    }
    return count;
  }

  async verifyAccessToken(token: string) {
    if (token.startsWith('v4.public.') && this.pasetoPublicKey) {
      try {
        const { claims } = await verifyPasetoV4Public(token, this.pasetoPublicKey, {
          expectedIssuer: this.issuer,
        });
        if (this.revokedJtis.has(claims.jti)) {
          return { valid: false, claims: null, error: 'Access token has been revoked.' };
        }
        if (this.revokedSubjects.has(claims.sub)) {
          return { valid: false, claims: null, error: 'User sessions were globally revoked.' };
        }
        return {
          valid: true,
          claims: {
            iss: claims.iss,
            sub: claims.sub,
            aud: String(claims.aud ?? ''),
            jti: claims.jti,
            iat: Math.floor(Date.parse(claims.iat) / 1000),
            exp: Math.floor(Date.parse(claims.exp) / 1000),
            email: typeof claims.email === 'string' ? claims.email : undefined,
            scope: typeof claims.scope === 'string' ? claims.scope : undefined,
          } as JwtClaims,
        };
      } catch (err) {
        return { valid: false, claims: null, error: err instanceof Error ? err.message : 'Invalid PASETO token.' };
      }
    }

    const res = await verifyEs256Jwt(token, this.publicKey, { expectedIssuer: this.issuer });
    if (!res.valid || !res.claims) return res;
    if (this.revokedJtis.has(res.claims.jti)) {
      return { valid: false, claims: null, error: 'Access token has been revoked.' };
    }
    if (this.revokedSubjects.has(res.claims.sub)) {
      return { valid: false, claims: null, error: 'User sessions were globally revoked.' };
    }
    return res;
  }
}
