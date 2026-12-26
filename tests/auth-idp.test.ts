import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { generateEs256KeyPair } from '../src/crypto/jwt.ts';
import { generatePkcePair, OidcAuthorizationEngine, verifyPkceS256 } from '../src/auth-idp/oauth.ts';

describe('OAuth 2.1 + OIDC PKCE & Revocation Engine', () => {
  it('generates and verifies S256 PKCE pairs and rejects mismatched verifiers', async () => {
    const pair = await generatePkcePair();
    assert.equal(pair.method, 'S256');
    assert.ok(pair.verifier.length >= 43);
    assert.equal(await verifyPkceS256(pair.verifier, pair.challenge), true);
    assert.equal(await verifyPkceS256('wrong-verifier-value-that-is-long-enough-123456', pair.challenge), false);
    assert.equal(await verifyPkceS256('short', pair.challenge), false);
  });

  it('completes PKCE authorization code exchange with short-lived ES256 JWT and rejects replay', async () => {
    const { privateKey, publicKey } = await generateEs256KeyPair();
    const engine = new OidcAuthorizationEngine({
      issuer: 'https://keystone.test',
      privateKey,
      publicKey,
      accessTokenTtlSec: 600,
    });

    const pkce = await generatePkcePair();
    const authCode = engine.issueAuthorizationCode({
      clientId: 'client-web',
      redirectUri: 'https://app.example/callback',
      codeChallenge: pkce.challenge,
      codeChallengeMethod: 'S256',
      subject: 'user-1',
      email: 'user@example.com',
      scopes: ['openid', 'email'],
    });

    // Wrong verifier fails
    await assert.rejects(() =>
      engine.exchangeAuthorizationCode({
        code: authCode.code,
        clientId: 'client-web',
        redirectUri: 'https://app.example/callback',
        codeVerifier: 'invalid-verifier-with-sufficient-length-0000000',
      })
    );

    // Valid exchange succeeds with 600s TTL
    const tokens = await engine.exchangeAuthorizationCode({
      code: authCode.code,
      clientId: 'client-web',
      redirectUri: 'https://app.example/callback',
      codeVerifier: pkce.verifier,
    });
    assert.equal(tokens.expires_in, 600);
    assert.equal(tokens.token_type, 'Bearer');

    const verified = await engine.verifyAccessToken(tokens.access_token);
    assert.equal(verified.valid, true);
    assert.equal(verified.claims?.sub, 'user-1');

    // Authorization code replay must fail
    await assert.rejects(() =>
      engine.exchangeAuthorizationCode({
        code: authCode.code,
        clientId: 'client-web',
        redirectUri: 'https://app.example/callback',
        codeVerifier: pkce.verifier,
      })
    );
  });

  it('rotates refresh tokens and revokes the entire token family upon replay attack', async () => {
    const { privateKey, publicKey } = await generateEs256KeyPair();
    const engine = new OidcAuthorizationEngine({
      issuer: 'https://keystone.test',
      privateKey,
      publicKey,
    });

    const pkce = await generatePkcePair();
    const code = engine.issueAuthorizationCode({
      clientId: 'client-mobile',
      redirectUri: 'https://mobile.example/cb',
      codeChallenge: pkce.challenge,
      codeChallengeMethod: 'S256',
      subject: 'user-2',
      email: 'mobile@example.com',
      scopes: ['openid'],
    });

    const t1 = await engine.exchangeAuthorizationCode({
      code: code.code,
      clientId: 'client-mobile',
      redirectUri: 'https://mobile.example/cb',
      codeVerifier: pkce.verifier,
    });

    const t2 = await engine.rotateRefreshToken(t1.refresh_token);
    assert.equal(t2.family_id, t1.family_id);
    assert.notEqual(t2.refresh_token, t1.refresh_token);

    // Replaying t1 (already rotated) triggers replay detection & revokes the whole family
    await assert.rejects(() => engine.rotateRefreshToken(t1.refresh_token), /replay/i);

    // Subsequent use of t2 must also fail because the entire family was revoked
    await assert.rejects(() => engine.rotateRefreshToken(t2.refresh_token), /revoked/i);
  });

  it('enforces real-time JTI revocation and global subject kill-switch', async () => {
    const { privateKey, publicKey } = await generateEs256KeyPair();
    const engine = new OidcAuthorizationEngine({
      issuer: 'https://keystone.test',
      privateKey,
      publicKey,
    });

    const pkce = await generatePkcePair();
    const code = engine.issueAuthorizationCode({
      clientId: 'client-a',
      redirectUri: 'https://a.example/cb',
      codeChallenge: pkce.challenge,
      codeChallengeMethod: 'S256',
      subject: 'user-kill',
      email: 'kill@example.com',
      scopes: ['openid'],
    });

    const tokens = await engine.exchangeAuthorizationCode({
      code: code.code,
      clientId: 'client-a',
      redirectUri: 'https://a.example/cb',
      codeVerifier: pkce.verifier,
    });

    engine.revokeJti(tokens.jti);
    const jtiCheck = await engine.verifyAccessToken(tokens.access_token);
    assert.equal(jtiCheck.valid, false);
    assert.match(jtiCheck.error ?? '', /revoked/i);

    const pkce2 = await generatePkcePair();
    const code2 = engine.issueAuthorizationCode({
      clientId: 'client-b',
      redirectUri: 'https://b.example/cb',
      codeChallenge: pkce2.challenge,
      codeChallengeMethod: 'S256',
      subject: 'user-kill',
      email: 'kill@example.com',
      scopes: ['openid'],
    });
    const tokens2 = await engine.exchangeAuthorizationCode({
      code: code2.code,
      clientId: 'client-b',
      redirectUri: 'https://b.example/cb',
      codeVerifier: pkce2.verifier,
    });

    const revokedFamilies = engine.revokeAllForSubject('user-kill');
    assert.ok(revokedFamilies >= 1);

    const globalCheck = await engine.verifyAccessToken(tokens2.access_token);
    assert.equal(globalCheck.valid, false);
    assert.match(globalCheck.error ?? '', /globally revoked/i);
    await assert.rejects(() => engine.rotateRefreshToken(tokens2.refresh_token), /revoked/i);
  });

  it('rejects non-S256 PKCE methods', () => {
    return generateEs256KeyPair().then(({ privateKey, publicKey }) => {
      const engine = new OidcAuthorizationEngine({
        issuer: 'https://keystone.test',
        privateKey,
        publicKey,
      });
      assert.throws(
        () =>
          engine.issueAuthorizationCode({
            clientId: 'c',
            redirectUri: 'https://c.example/cb',
            codeChallenge: 'x'.repeat(43),
            codeChallengeMethod: 'plain',
            subject: 'u',
            email: 'u@example.com',
            scopes: ['openid'],
          }),
        /S256/
      );
    });
  });
});
