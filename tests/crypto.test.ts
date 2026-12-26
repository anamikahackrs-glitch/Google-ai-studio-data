import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildAuditHashChain,
  decryptAes256Gcm,
  encryptAes256Gcm,
  envelopeDecrypt,
  envelopeEncrypt,
  generateScopedApiKey,
  hmacSha256Hex,
  verifyApiKeyAgainstHash,
  verifyAuditHashChain,
} from '../src/crypto/engine.ts';
import { exportPublicJwk, generateEs256KeyPair, signEs256Jwt, verifyEs256Jwt } from '../src/crypto/jwt.ts';

describe('Zero-Knowledge Crypto & KMS Engine', () => {
  it('performs AES-256-GCM encrypt/decrypt roundtrip and rejects wrong passphrase', async () => {
    const secret = 'zero-knowledge-vault-secret-value-42';
    const passphrase = 'CorrectHorseBatteryStaple!99';

    const encrypted = await encryptAes256Gcm(secret, passphrase);
    assert.equal(encrypted.algorithm, 'AES-256-GCM');
    assert.notEqual(encrypted.ciphertext, secret);

    const decrypted = await decryptAes256Gcm(encrypted, passphrase);
    assert.equal(decrypted, secret);

    await assert.rejects(() => decryptAes256Gcm(encrypted, 'WrongPassphrase!00'));
  });

  it('seals and unseals data using KMS envelope encryption (DEK wrapped by KEK)', async () => {
    const kek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, [
      'encrypt',
      'decrypt',
    ]);
    const wrongKek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, [
      'encrypt',
      'decrypt',
    ]);

    const payload = JSON.stringify({ user: 'admin@keystone.local', role: 'security_admin' });
    const sealed = await envelopeEncrypt(payload, kek, 'kms-v2');

    assert.equal(sealed.algorithm, 'AES-256-GCM-ENVELOPE');
    assert.equal(sealed.keyVersion, 'kms-v2');
    assert.notEqual(sealed.ciphertext, payload);

    const unsealed = await envelopeDecrypt(sealed, kek);
    assert.equal(unsealed, payload);

    await assert.rejects(() => envelopeDecrypt(sealed, wrongKek));
  });

  it('generates scoped sk_live_ and sk_test_ API keys and verifies hashes in constant time', async () => {
    const prod = await generateScopedApiKey('production', 'sk');
    assert.match(prod.rawKey, /^sk_live_[A-Za-z0-9]{36}$/);
    assert.match(prod.prefix, /^sk_live_[A-Za-z0-9]{8}$/);
    assert.match(prod.keyHash, /^[0-9a-f]{64}$/);
    assert.equal(await verifyApiKeyAgainstHash(prod.rawKey, prod.keyHash), true);
    assert.equal(await verifyApiKeyAgainstHash(`${prod.rawKey}x`, prod.keyHash), false);

    const test = await generateScopedApiKey('sandbox', 'sk');
    assert.match(test.rawKey, /^sk_test_[A-Za-z0-9]{36}$/);

    const legacy = await generateScopedApiKey('production', 'ks');
    assert.match(legacy.rawKey, /^ks_live_[A-Za-z0-9]{36}$/);
  });

  it('produces deterministic HMAC-SHA256 webhook signatures', async () => {
    const sig1 = await hmacSha256Hex('whsec_test', '{"event":"threat.blocked"}');
    const sig2 = await hmacSha256Hex('whsec_test', '{"event":"threat.blocked"}');
    const sig3 = await hmacSha256Hex('whsec_other', '{"event":"threat.blocked"}');
    assert.equal(sig1, sig2);
    assert.notEqual(sig1, sig3);
    assert.match(sig1, /^[0-9a-f]{64}$/);
  });

  it('signs and verifies ES256 JWTs and rejects tampering, expiry, and wrong issuer', async () => {
    const { privateKey, publicKey } = await generateEs256KeyPair();
    const other = await generateEs256KeyPair();
    const jwk = await exportPublicJwk(publicKey, 'test-kid-1');
    assert.equal(jwk.alg, 'ES256');
    assert.equal(jwk.kid, 'test-kid-1');

    const now = Math.floor(Date.now() / 1000);
    const token = await signEs256Jwt(
      {
        iss: 'https://keystone.test',
        sub: 'uid-123',
        aud: 'app-client',
        jti: 'jti-123',
        iat: now,
        exp: now + 600,
        email: 'user@keystone.test',
      },
      privateKey,
      'test-kid-1'
    );

    const ok = await verifyEs256Jwt(token, publicKey, { expectedIssuer: 'https://keystone.test', nowEpochSec: now + 60 });
    assert.equal(ok.valid, true);
    assert.equal(ok.claims?.sub, 'uid-123');

    const wrongKey = await verifyEs256Jwt(token, other.publicKey);
    assert.equal(wrongKey.valid, false);

    const wrongIss = await verifyEs256Jwt(token, publicKey, { expectedIssuer: 'https://evil.test' });
    assert.equal(wrongIss.valid, false);

    const expired = await verifyEs256Jwt(token, publicKey, { nowEpochSec: now + 601 });
    assert.equal(expired.valid, false);
    assert.match(expired.error ?? '', /expired/i);

    const parts = token.split('.');
    const tampered = `${parts[0]}.${parts[1]}a.${parts[2]}`;
    const tamperedRes = await verifyEs256Jwt(tampered, publicKey);
    assert.equal(tamperedRes.valid, false);
  });

  it('builds tamper-evident audit hash chains and detects modification', async () => {
    const chained = await buildAuditHashChain([
      { id: '1', action: 'auth.login', actorEmail: 'a@example.com', target: 'SSO', timestamp: '2026-12-25T10:00:00Z' },
      { id: '2', action: 'key.create', actorEmail: 'a@example.com', target: 'sk_live_abc', timestamp: '2026-12-25T10:01:00Z' },
      { id: '3', action: 'policy.update', actorEmail: 'a@example.com', target: 'MFA', timestamp: '2026-12-25T10:02:00Z' },
    ]);

    const verified = await verifyAuditHashChain(chained);
    assert.equal(verified.valid, true);
    assert.equal(verified.checked, 3);
    assert.equal(verified.brokenAtIndex, null);
    assert.equal(verified.headHash, chained[2].entryHash);

    const tampered = chained.map((entry, idx) => (idx === 1 ? { ...entry, target: 'sk_live_tampered' } : entry));
    const checkTampered = await verifyAuditHashChain(tampered);
    assert.equal(checkTampered.valid, false);
    assert.equal(checkTampered.brokenAtIndex, 1);
  });
});
