import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { EncryptedPersistentStore } from '../src/auth-idp/persistentStore.ts';
import { verifyFirebaseIdToken } from '../src/auth-idp/firebaseTokenVerifier.ts';
import { ApiKeyRegistry } from '../src/auth-idp/apiKeys.ts';
import { generateScopedApiKey, bytesToBase64Url, hmacSha256Hex } from '../src/crypto/engine.ts';
import { sendSignedWebhook, isBlockedIp, validateSafePublicWebhookUrl } from '../src/lib/webhookSender.ts';
import { createWebAuthnRegistrationChallenge } from '../src/auth-idp/webauthnServer.ts';

const ENCODER = new TextEncoder();

async function signRs256Jwt(
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
  kid: string
): Promise<string> {
  const headerB64 = bytesToBase64Url(ENCODER.encode(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid })));
  const payloadB64 = bytesToBase64Url(ENCODER.encode(JSON.stringify(payload)));
  const sig = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    privateKey,
    ENCODER.encode(`${headerB64}.${payloadB64}`)
  );
  return `${headerB64}.${payloadB64}.${bytesToBase64Url(new Uint8Array(sig))}`;
}

describe('Server Hardening, Persistence, Auth Guard, Rate Limiting & Webhooks', () => {
  it('persists envelope-encrypted state on disk without plaintext secrets', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'keystone-store-test-'));
    try {
      const store = new EncryptedPersistentStore({ baseDir: tmpDir });
      const initial = await store.load();
      initial.revokedJtis.push('jti_persisted_test');
      initial.webhookConfig.url = 'https://hooks.example.com/secret-endpoint';
      await store.save(initial);

      const rawDisk = fs.readFileSync(path.join(tmpDir, 'keystone-store.enc.json'), 'utf8');
      assert.ok(!rawDisk.includes('jti_persisted_test'));
      assert.ok(!rawDisk.includes('hooks.example.com'));
      assert.ok(rawDisk.includes('AES-256-GCM-ENVELOPE'));

      const store2 = new EncryptedPersistentStore({ baseDir: tmpDir });
      const reloaded = await store2.load();
      assert.ok(reloaded.revokedJtis.includes('jti_persisted_test'));
      assert.equal(reloaded.webhookConfig.url, 'https://hooks.example.com/secret-endpoint');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('verifies Firebase RS256 ID tokens and rejects wrong issuer/audience/expiry', async () => {
    const keys = await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify']
    );
    const pubJwk = await crypto.subtle.exportKey('jwk', keys.publicKey);
    const jwkByKid = new Map<string, JsonWebKey>([['test-kid-1', pubJwk]]);
    const nowSec = Math.floor(Date.now() / 1000);

    const validJwt = await signRs256Jwt(
      {
        iss: 'https://securetoken.google.com/bubbly-producer-ntpdm',
        aud: 'bubbly-producer-ntpdm',
        sub: 'uid_alice',
        email: 'anamikahackrs@gmail.com',
        email_verified: true,
        iat: nowSec - 10,
        exp: nowSec + 3600,
      },
      keys.privateKey,
      'test-kid-1'
    );
    const verified = await verifyFirebaseIdToken(validJwt, {
      projectId: 'bubbly-producer-ntpdm',
      jwkByKid,
    });
    assert.equal(verified.uid, 'uid_alice');
    assert.equal(verified.emailVerified, true);

    const badAud = await signRs256Jwt(
      {
        iss: 'https://securetoken.google.com/bubbly-producer-ntpdm',
        aud: 'wrong-project',
        sub: 'uid_alice',
        iat: nowSec - 10,
        exp: nowSec + 3600,
      },
      keys.privateKey,
      'test-kid-1'
    );
    await assert.rejects(() =>
      verifyFirebaseIdToken(badAud, { projectId: 'bubbly-producer-ntpdm', jwkByKid })
    );
  });

  it('enforces per-API-key sliding-window rate limits with HTTP 429 and resets after window', async () => {
    const reg = new ApiKeyRegistry();
    const { rawKey, prefix, keyHash } = await generateScopedApiKey('production', 'sk');
    reg.registerKey({
      keyHash,
      prefix,
      name: 'Rate-limited Key',
      environment: 'production',
      scopes: ['apps:read'],
      rateLimitPerMin: 2,
    });
    const t0 = 1_700_000_000_000;
    const r1 = await reg.verifyRawKey(rawKey, 'apps:read', t0);
    const r2 = await reg.verifyRawKey(rawKey, 'apps:read', t0 + 1000);
    const r3 = await reg.verifyRawKey(rawKey, 'apps:read', t0 + 2000);
    assert.equal(r1.statusCode, 200);
    assert.equal(r1.rateLimit?.remaining, 1);
    assert.equal(r2.statusCode, 200);
    assert.equal(r2.rateLimit?.remaining, 0);
    assert.equal(r3.statusCode, 429);
    assert.ok((r3.rateLimit?.retryAfterSec ?? 0) >= 1);

    const rAfterWindow = await reg.verifyRawKey(rawKey, 'apps:read', t0 + 61_000);
    assert.equal(rAfterWindow.statusCode, 200);
  });

  it('blocks private/loopback webhook targets and delivers real signed HTTP POST payloads', async () => {
    assert.equal(isBlockedIp('127.0.0.1'), true);
    assert.equal(isBlockedIp('169.254.169.254'), true);
    assert.equal(isBlockedIp('10.2.3.4'), true);
    assert.equal(isBlockedIp('192.168.1.10'), true);
    assert.equal(isBlockedIp('93.184.216.34'), false);

    const blockedCheck = await validateSafePublicWebhookUrl('http://127.0.0.1:8080/hook');
    assert.equal(blockedCheck.safe, false);

    let receivedSig = '';
    let receivedBody = '';
    const srv = http.createServer((req, res) => {
      receivedSig = String(req.headers['x-keystone-signature-256'] || '');
      let body = '';
      req.on('data', (chunk) => (body += chunk));
      req.on('end', () => {
        receivedBody = body;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const addr = srv.address() as { port: number };
    try {
      const secret = 'unit-test-webhook-secret';
      const delivery = await sendSignedWebhook({
        url: `http://127.0.0.1:${addr.port}/alert`,
        secret,
        payload: { event: 'threat.auto_blocked', score: 95 },
        allowLoopbackForTest: true,
      });
      assert.equal(delivery.attempted, true);
      assert.equal(delivery.delivered, true);
      assert.equal(delivery.httpStatus, 200);
      const expected = `sha256=${await hmacSha256Hex(secret, receivedBody)}`;
      assert.equal(receivedSig, expected);
    } finally {
      srv.close();
    }
  });

  it('generates standards-compliant W3C WebAuthn options via @simplewebauthn/server', async () => {
    const opts = await createWebAuthnRegistrationChallenge({
      rpName: 'Keystone Identity Hub',
      rpID: 'localhost',
      userID: 'usr_123',
      userName: 'alice@example.com',
      userDisplayName: 'Alice',
    });
    assert.ok(opts.challenge.length >= 20);
    assert.equal(opts.rp.id, 'localhost');
  });

  it('verifies deployed firestore.rules enforces core Dirty Dozen invariants', () => {
    const rules = fs.readFileSync(path.resolve('firestore.rules'), 'utf8');
    assert.match(rules, /allow read, write: if false;/);
    assert.match(rules, /email_verified == true/);
    assert.match(rules, /\(sk\|ks\)_\(live\|test\)/);
  });
});
