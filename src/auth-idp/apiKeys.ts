/**
 * /src/auth-idp/apiKeys.ts
 * Zero-Knowledge API Key Registry (SHA-256 Hash-Only Storage).
 * Supports unlimited key creation, granular scoping, constant-time hash verification,
 * expiry checks, and instant revocation.
 */

import { constantTimeHexEqual, sha256Hex } from '../crypto/engine.ts';

export interface RegisteredApiKey {
  keyHash: string; // Lowercase 64-char SHA-256 hex digest (never raw secret)
  prefix: string;
  name: string;
  environment: 'production' | 'sandbox';
  scopes: string[];
  rateLimitPerMin: number;
  expiresAt?: string;
  status: 'active' | 'revoked';
  createdAt: string;
  revokedAt?: string;
}

const KEY_HASH_PATTERN = /^[0-9a-f]{64}$/;
const PREFIX_PATTERN = /^(sk|ks)_(live|test)_[a-zA-Z0-9]+$/;

export interface RateLimitInfo {
  limit: number;
  remaining: number;
  resetAtSec: number;
  retryAfterSec: number;
}

export class ApiKeyRegistry {
  private readonly keysByHash = new Map<string, RegisteredApiKey>();
  private readonly usageTimestampsByHash = new Map<string, number[]>();

  exportRecords(): RegisteredApiKey[] {
    return Array.from(this.keysByHash.values()).map((r) => ({ ...r, scopes: [...r.scopes] }));
  }

  importRecords(records: RegisteredApiKey[]): void {
    this.keysByHash.clear();
    for (const r of records) {
      if (KEY_HASH_PATTERN.test(r.keyHash)) {
        this.keysByHash.set(r.keyHash.toLowerCase(), { ...r, scopes: [...r.scopes] });
      }
    }
  }

  registerKey(input: {
    keyHash: string;
    prefix: string;
    name: string;
    environment: 'production' | 'sandbox';
    scopes: string[];
    rateLimitPerMin?: number;
    expiresAt?: string;
  }): RegisteredApiKey {
    const normalizedHash = input.keyHash.trim().toLowerCase();
    if (!KEY_HASH_PATTERN.test(normalizedHash)) {
      throw new Error('keyHash must be a valid 64-character SHA-256 hex digest.');
    }
    if (!PREFIX_PATTERN.test(input.prefix.trim())) {
      throw new Error('prefix must match (sk|ks)_(live|test)_<alphanumeric>.');
    }

    const record: RegisteredApiKey = {
      keyHash: normalizedHash,
      prefix: input.prefix.trim(),
      name: input.name.trim() || 'API Key',
      environment: input.environment,
      scopes: input.scopes.length ? Array.from(new Set(input.scopes)) : ['apps:read'],
      rateLimitPerMin: Math.max(1, input.rateLimitPerMin ?? 1000),
      expiresAt: input.expiresAt,
      status: 'active',
      createdAt: new Date().toISOString(),
    };
    this.keysByHash.set(normalizedHash, record);
    return record;
  }

  revokeByHash(keyHash: string): boolean {
    const rec = this.keysByHash.get(keyHash.trim().toLowerCase());
    if (!rec || rec.status === 'revoked') return false;
    rec.status = 'revoked';
    rec.revokedAt = new Date().toISOString();
    return true;
  }

  revokeByPrefix(prefix: string): number {
    let count = 0;
    for (const rec of this.keysByHash.values()) {
      if (rec.prefix === prefix && rec.status === 'active') {
        rec.status = 'revoked';
        rec.revokedAt = new Date().toISOString();
        count += 1;
      }
    }
    return count;
  }

  isPrefixRevoked(prefix: string): boolean {
    let sawActive = false;
    let sawRevoked = false;
    for (const rec of this.keysByHash.values()) {
      if (rec.prefix === prefix) {
        if (rec.status === 'active') sawActive = true;
        if (rec.status === 'revoked') sawRevoked = true;
      }
    }
    return sawRevoked && !sawActive;
  }

  async verifyRawKey(
    rawKey: string,
    requiredScope?: string,
    nowMs = Date.now(),
    options?: { consumeRateLimit?: boolean }
  ): Promise<{
    valid: boolean;
    record: RegisteredApiKey | null;
    statusCode: 200 | 401 | 403 | 429;
    rateLimit?: RateLimitInfo;
    error?: string;
  }> {
    const candidate = rawKey.trim();
    if (!/^(sk|ks)_(live|test)_[a-zA-Z0-9]+$/.test(candidate)) {
      return { valid: false, record: null, statusCode: 401, error: 'Malformed API key format.' };
    }
    const candidateHash = await sha256Hex(candidate);

    let matched: RegisteredApiKey | null = null;
    for (const [storedHash, rec] of this.keysByHash.entries()) {
      if (await constantTimeHexEqual(candidateHash, storedHash)) {
        matched = rec;
      }
    }
    if (!matched) {
      return { valid: false, record: null, statusCode: 401, error: 'API key not recognized.' };
    }
    if (matched.status !== 'active') {
      return { valid: false, record: matched, statusCode: 403, error: 'API key has been revoked.' };
    }
    if (matched.expiresAt && Date.parse(matched.expiresAt) <= nowMs) {
      return { valid: false, record: matched, statusCode: 403, error: 'API key has expired.' };
    }
    if (
      requiredScope &&
      !matched.scopes.includes('*') &&
      !matched.scopes.includes(requiredScope)
    ) {
      return {
        valid: false,
        record: matched,
        statusCode: 403,
        error: `Missing required scope: ${requiredScope}.`,
      };
    }

    const windowMs = 60_000;
    const cutoff = nowMs - windowMs;
    const existing = (this.usageTimestampsByHash.get(matched.keyHash) ?? []).filter((t) => t > cutoff);
    const oldest = existing[0] ?? nowMs;
    const resetAtSec = Math.ceil((oldest + windowMs) / 1000);
    const consume = options?.consumeRateLimit !== false;

    if (consume && existing.length >= matched.rateLimitPerMin) {
      const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - nowMs) / 1000));
      this.usageTimestampsByHash.set(matched.keyHash, existing);
      return {
        valid: false,
        record: matched,
        statusCode: 429,
        rateLimit: {
          limit: matched.rateLimitPerMin,
          remaining: 0,
          resetAtSec,
          retryAfterSec,
        },
        error: `Rate limit exceeded (${matched.rateLimitPerMin} req/min). Retry in ${retryAfterSec}s.`,
      };
    }

    if (consume) {
      existing.push(nowMs);
      this.usageTimestampsByHash.set(matched.keyHash, existing);
    }

    return {
      valid: true,
      record: matched,
      statusCode: 200,
      rateLimit: {
        limit: matched.rateLimitPerMin,
        remaining: Math.max(0, matched.rateLimitPerMin - existing.length),
        resetAtSec,
        retryAfterSec: 0,
      },
    };
  }

  countActive(): number {
    let n = 0;
    for (const rec of this.keysByHash.values()) {
      if (rec.status === 'active') n += 1;
    }
    return n;
  }
}
