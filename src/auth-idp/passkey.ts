/**
 * /src/auth-idp/passkey.ts
 * Verifiable WebAuthn / FIDO2-compatible ECDSA P-256 Passkey Registration & Challenge-Response Engine.
 * Stores public keys only (never private keys), enforces single-use expiring CSPRNG challenges,
 * strictly monotonic sign counters (clone detection), and instant credential revocation.
 */

import { base64UrlToBytes, bytesToBase64Url } from '../crypto/engine.ts';

const ENCODER = new TextEncoder();

export interface PasskeyCredentialRecord {
  credentialId: string;
  userId: string;
  label: string;
  publicKeyJwk: JsonWebKey;
  authenticatorType: 'platform_biometric' | 'security_key' | 'trusted_device_fallback';
  signCount: number;
  createdAt: number;
  lastUsedAt: number | null;
  revoked: boolean;
}

export interface PasskeyChallenge {
  challengeId: string;
  userId: string;
  challenge: string; // base64url encoded 32-byte CSPRNG nonce
  expiresAt: number;
  used: boolean;
}

export interface PasskeyAssertionInput {
  challengeId: string;
  challenge: string;
  credentialId: string;
  userId: string;
  signature: string; // base64url encoded ECDSA P-256 SHA-256 signature over challenge bytes
  signCount: number;
}

export interface PasskeyVerificationResult {
  verified: boolean;
  credentialId: string | null;
  error?: string;
}

export async function generatePasskeyKeyPair(): Promise<{
  keyPair: CryptoKeyPair;
  publicKeyJwk: JsonWebKey;
}> {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const publicKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  return { keyPair, publicKeyJwk };
}

export async function signPasskeyChallenge(
  privateKey: CryptoKey,
  challengeBase64Url: string
): Promise<string> {
  const challengeBytes = base64UrlToBytes(challengeBase64Url);
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    challengeBytes
  );
  return bytesToBase64Url(new Uint8Array(sig));
}

export class PasskeyRegistry {
  private readonly credentials = new Map<string, PasskeyCredentialRecord>();
  private readonly challenges = new Map<string, PasskeyChallenge>();
  private readonly challengeTtlMs: number;

  constructor(options?: { challengeTtlMs?: number }) {
    this.challengeTtlMs = options?.challengeTtlMs ?? 120_000;
  }

  private randomId(prefix: string): string {
    const bytes = new Uint8Array(18);
    crypto.getRandomValues(bytes);
    return `${prefix}_${bytesToBase64Url(bytes)}`;
  }

  async registerCredential(params: {
    userId: string;
    label: string;
    publicKeyJwk: JsonWebKey;
    authenticatorType?: PasskeyCredentialRecord['authenticatorType'];
  }): Promise<PasskeyCredentialRecord> {
    if (!params.userId.trim()) {
      throw new Error('userId is required for passkey registration.');
    }
    const { publicKeyJwk } = params;
    if (publicKeyJwk.kty !== 'EC' || publicKeyJwk.crv !== 'P-256' || !publicKeyJwk.x || !publicKeyJwk.y) {
      throw new Error('Passkey public key must be an EC P-256 JWK.');
    }
    if ('d' in publicKeyJwk && publicKeyJwk.d) {
      throw new Error('Private key material must never be registered on the server.');
    }

    // Validate importability
    await crypto.subtle.importKey(
      'jwk',
      publicKeyJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );

    const record: PasskeyCredentialRecord = {
      credentialId: this.randomId('pk'),
      userId: params.userId,
      label: params.label.trim() || 'Registered Passkey',
      publicKeyJwk: {
        kty: 'EC',
        crv: 'P-256',
        x: publicKeyJwk.x,
        y: publicKeyJwk.y,
        ext: true,
      },
      authenticatorType: params.authenticatorType ?? 'platform_biometric',
      signCount: 0,
      createdAt: Date.now(),
      lastUsedAt: null,
      revoked: false,
    };

    this.credentials.set(record.credentialId, record);
    return record;
  }

  issueChallenge(userId: string, nowMs = Date.now()): PasskeyChallenge {
    if (!userId.trim()) {
      throw new Error('userId is required to issue a challenge.');
    }
    const nonce = new Uint8Array(32);
    crypto.getRandomValues(nonce);
    const challenge: PasskeyChallenge = {
      challengeId: this.randomId('ch'),
      userId,
      challenge: bytesToBase64Url(nonce),
      expiresAt: nowMs + this.challengeTtlMs,
      used: false,
    };
    this.challenges.set(challenge.challengeId, challenge);
    return challenge;
  }

  revokeCredential(credentialId: string): boolean {
    const rec = this.credentials.get(credentialId);
    if (!rec || rec.revoked) return false;
    rec.revoked = true;
    return true;
  }

  exportCredentials(): PasskeyCredentialRecord[] {
    return Array.from(this.credentials.values()).map((c) => ({ ...c, publicKeyJwk: { ...c.publicKeyJwk } }));
  }

  importCredentials(records: PasskeyCredentialRecord[]): void {
    this.credentials.clear();
    for (const r of records) {
      this.credentials.set(r.credentialId, { ...r, publicKeyJwk: { ...r.publicKeyJwk } });
    }
  }

  getCredential(credentialId: string): PasskeyCredentialRecord | undefined {
    return this.credentials.get(credentialId);
  }

  async verifyAssertion(
    input: PasskeyAssertionInput,
    nowMs = Date.now()
  ): Promise<PasskeyVerificationResult> {
    const challenge = this.challenges.get(input.challengeId);
    if (!challenge) {
      return { verified: false, credentialId: null, error: 'Unknown challenge ID.' };
    }
    if (challenge.used) {
      return { verified: false, credentialId: null, error: 'Challenge has already been used (replay blocked).' };
    }
    if (challenge.expiresAt <= nowMs) {
      return { verified: false, credentialId: null, error: 'Challenge has expired.' };
    }
    if (challenge.userId !== input.userId || challenge.challenge !== input.challenge) {
      return { verified: false, credentialId: null, error: 'Challenge mismatch for user.' };
    }

    const cred = this.credentials.get(input.credentialId);
    if (!cred) {
      return { verified: false, credentialId: null, error: 'Unknown passkey credential.' };
    }
    if (cred.revoked) {
      return { verified: false, credentialId: cred.credentialId, error: 'Passkey credential has been revoked.' };
    }
    if (cred.userId !== input.userId) {
      return { verified: false, credentialId: cred.credentialId, error: 'Credential does not belong to user.' };
    }
    if (!Number.isInteger(input.signCount) || input.signCount <= cred.signCount) {
      return {
        verified: false,
        credentialId: cred.credentialId,
        error: 'Non-monotonic authenticator signCount detected (possible clone).',
      };
    }

    // Consume challenge before cryptographic verification to prevent concurrent replay
    challenge.used = true;

    try {
      const pubKey = await crypto.subtle.importKey(
        'jwk',
        cred.publicKeyJwk,
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );
      const valid = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        pubKey,
        base64UrlToBytes(input.signature),
        base64UrlToBytes(challenge.challenge)
      );
      if (!valid) {
        return { verified: false, credentialId: cred.credentialId, error: 'Invalid passkey ECDSA signature.' };
      }
      cred.signCount = input.signCount;
      cred.lastUsedAt = nowMs;
      return { verified: true, credentialId: cred.credentialId };
    } catch {
      return { verified: false, credentialId: cred.credentialId, error: 'Malformed passkey signature encoding.' };
    }
  }
}

export function encodeChallengeHint(label: string): Uint8Array {
  return ENCODER.encode(label.trim());
}
