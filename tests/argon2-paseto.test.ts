import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { encryptAes256Gcm, decryptAes256Gcm } from '../src/crypto/engine.ts';
import {
  generatePasetoV4KeyPair,
  signPasetoV4Public,
  verifyPasetoV4Public,
} from '../src/crypto/paseto.ts';
import { generateEs256KeyPair } from '../src/crypto/jwt.ts';
import { generatePkcePair, OidcAuthorizationEngine } from '../src/auth-idp/oauth.ts';

describe('Argon2id Encryption & PASETO v4.public Tokens', () => {
  it('encrypts and decrypts with Argon2id by default and rejects wrong passphrases', async () => {
    const secret = 'zk-secret-argon2id-payload-42';
    const sealed = await encryptAes256Gcm(secret, 'StrongPass!2026', {
      kdf: 'argon2id',
      kdfParams: { t: 2, m: 4096, p: 1 },
    });
    assert.equal(sealed.kdf, 'argon2id');
    assert.notEqual(sealed.ciphertext, secret);
    const decrypted = await decryptAes256Gcm(sealed, 'StrongPass!2026');
    assert.equal(decrypted, secret);
    await assert.rejects(() => decryptAes256Gcm(sealed, 'WrongPass!2026'));
  });

  it('remains backward-compatible with legacy PBKDF2-SHA256 payloads', async () => {
    const sealed = await encryptAes256Gcm('legacy-vault-value', 'OldPassphrase!1', {
      kdf: 'pbkdf2',
    });
    assert.equal(sealed.kdf, 'pbkdf2');
    const decrypted = await decryptAes256Gcm(sealed, 'OldPassphrase!1');
    assert.equal(decrypted, 'legacy-vault-value');
  });

  it('signs and verifies PASETO v4.public Ed25519 tokens and rejects tampering/expiry', async () => {
    const keys = await generatePasetoV4KeyPair();
    const now = Date.now();
    const token = await signPasetoV4Public(
      {
        iss: 'https://keystone.example.com',
        sub: 'usr_abc',
        aud: 'partner-app',
        jti: 'jti_1',
        iat: new Date(now).toISOString(),
        exp: new Date(now + 600_000).toISOString(),
      },
      keys.privateKey,
      { kid: 'k1' }
    );
    assert.ok(token.startsWith('v4.public.'));

    const ok = await verifyPasetoV4Public(token, keys.publicKey, {
      expectedIssuer: 'https://keystone.example.com',
      nowMs: now + 1000,
    });
    assert.equal(ok.claims.sub, 'usr_abc');
    assert.equal(ok.footer?.kid, 'k1');

    // Wrong issuer rejected
    await assert.rejects(() =>
      verifyPasetoV4Public(token, keys.publicKey, {
        expectedIssuer: 'https://evil.example.com',
      })
    );
    // Expired rejected
    await assert.rejects(() =>
      verifyPasetoV4Public(token, keys.publicKey, {
        expectedIssuer: 'https://keystone.example.com',
        nowMs: now + 700_000,
      })
    );
    // Tampered token rejected
    const tampered = token.slice(0, -3) + (token.endsWith('AAA') ? 'BBB' : 'AAA');
    await assert.rejects(() => verifyPasetoV4Public(tampered, keys.publicKey));
  });

  it('issues PASETO v4.public access_token + ES256 id_token with nonce from OidcAuthorizationEngine', async () => {
    const esKeys = await generateEs256KeyPair();
    const pasetoKeys = await generatePasetoV4KeyPair();
    const engine = new OidcAuthorizationEngine({
      issuer: 'https://keystone.example.com',
      privateKey: esKeys.privateKey,
      publicKey: esKeys.publicKey,
      pasetoPrivateKey: pasetoKeys.privateKey,
      pasetoPublicKey: pasetoKeys.publicKey,
    });
    const pkce = await generatePkcePair();
    const code = engine.issueAuthorizationCode({
      clientId: 'demo-partner-app',
      redirectUri: 'https://app.example.com/callback',
      codeChallenge: pkce.challenge,
      codeChallengeMethod: 'S256',
      subject: 'usr_123',
      email: 'alice@example.com',
      scopes: ['openid', 'profile', 'email'],
      state: 'xyz-state',
      nonce: 'nonce-789',
      tokenFormat: 'paseto',
    });
    const tokens = await engine.exchangeAuthorizationCode({
      code: code.code,
      clientId: 'demo-partner-app',
      redirectUri: 'https://app.example.com/callback',
      codeVerifier: pkce.verifier,
    });
    assert.equal(tokens.token_format, 'paseto_v4_public');
    assert.ok(tokens.access_token.startsWith('v4.public.'));
    assert.ok(typeof tokens.id_token === 'string' && tokens.id_token.split('.').length === 3);

    const verified = await engine.verifyAccessToken(tokens.access_token);
    assert.equal(verified.valid, true);
    assert.equal(verified.claims?.sub, 'usr_123');
    engine.revokeJti(tokens.jti);
    const afterRevoke = await engine.verifyAccessToken(tokens.access_token);
    assert.equal(afterRevoke.valid, false);
  });
});
