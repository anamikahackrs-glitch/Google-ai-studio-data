import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ApiKeyRegistry } from '../src/auth-idp/apiKeys.ts';
import { OidcAuthorizationEngine } from '../src/auth-idp/oauth.ts';
import { generateScopedApiKey } from '../src/crypto/engine.ts';
import { generateEs256KeyPair } from '../src/crypto/jwt.ts';
import { OneTapConnectClient } from '../src/sdk/client.ts';

describe('Unlimited API Key Registry & Scope Enforcement', () => {
  it('registers unlimited SHA-256 hashed keys, enforces granular scopes, expiry, and instant revocation', async () => {
    const registry = new ApiKeyRegistry();
    const issued = await Promise.all(
      Array.from({ length: 12 }, (_, i) => generateScopedApiKey(i % 2 === 0 ? 'production' : 'sandbox', 'sk'))
    );

    issued.forEach((k, i) => {
      registry.registerKey({
        keyHash: k.keyHash,
        prefix: k.prefix,
        name: `Service Key ${i}`,
        environment: i % 2 === 0 ? 'production' : 'sandbox',
        scopes: i === 0 ? ['openid', 'apps:read'] : ['apps:connect'],
        expiresAt: i === 1 ? '2020-01-01T00:00:00.000Z' : undefined,
      });
    });

    assert.equal(registry.countActive(), 12);

    // Valid key + allowed scope succeeds
    const ok = await registry.verifyRawKey(issued[0].rawKey, 'apps:read');
    assert.equal(ok.valid, true);
    assert.equal(ok.statusCode, 200);

    // Missing granular scope denied with 403
    const deniedScope = await registry.verifyRawKey(issued[0].rawKey, 'policies:write');
    assert.equal(deniedScope.valid, false);
    assert.equal(deniedScope.statusCode, 403);
    assert.match(deniedScope.error ?? '', /scope/i);

    // Expired key denied with 403
    const expired = await registry.verifyRawKey(issued[1].rawKey, 'apps:connect');
    assert.equal(expired.valid, false);
    assert.equal(expired.statusCode, 403);
    assert.match(expired.error ?? '', /expired/i);

    // Instant revocation blocks immediately
    assert.equal(registry.revokeByHash(issued[0].keyHash), true);
    assert.equal(registry.countActive(), 11);
    const revoked = await registry.verifyRawKey(issued[0].rawKey, 'apps:read');
    assert.equal(revoked.valid, false);
    assert.equal(revoked.statusCode, 403);
    assert.match(revoked.error ?? '', /revoked/i);

    // Rejects raw secret passed as keyHash
    assert.throws(() =>
      registry.registerKey({
        keyHash: issued[2].rawKey,
        prefix: issued[2].prefix,
        name: 'Bad Raw Key',
        environment: 'production',
        scopes: ['openid'],
      })
    );
  });
});

describe('Universal Connect SDK (OneTapConnectClient) End-to-End Flow', () => {
  it('discovers OIDC config, executes PKCE one-tap connect, rotates refresh token, and revokes', async () => {
    const { privateKey, publicKey } = await generateEs256KeyPair();
    const issuer = 'https://keystone.sdk.test';
    const engine = new OidcAuthorizationEngine({ issuer, privateKey, publicKey, accessTokenTtlSec: 600 });

    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = init?.body ? JSON.parse(String(init.body)) : {};

      if (url.endsWith('/api/sdk/openid-configuration')) {
        return new Response(
          JSON.stringify({ issuer, code_challenge_methods_supported: ['S256'] }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.endsWith('/api/oauth/authorize')) {
        const rec = engine.issueAuthorizationCode({
          clientId: body.client_id,
          redirectUri: body.redirect_uri,
          codeChallenge: body.code_challenge,
          codeChallengeMethod: body.code_challenge_method,
          subject: body.subject,
          email: body.email,
          scopes: String(body.scope).split(/\s+/),
        });
        return new Response(JSON.stringify({ code: rec.code }), { status: 200 });
      }
      if (url.endsWith('/api/oauth/token')) {
        try {
          const tokens =
            body.grant_type === 'authorization_code'
              ? await engine.exchangeAuthorizationCode({
                  code: body.code,
                  clientId: body.client_id,
                  redirectUri: body.redirect_uri,
                  codeVerifier: body.code_verifier,
                })
              : await engine.rotateRefreshToken(body.refresh_token);
          return new Response(JSON.stringify(tokens), { status: 200 });
        } catch (err) {
          return new Response(JSON.stringify({ error: (err as Error).message }), { status: 401 });
        }
      }
      if (url.endsWith('/api/oauth/userinfo')) {
        const headers = new Headers(init?.headers);
        const token = (headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
        const check = await engine.verifyAccessToken(token);
        return check.valid
          ? new Response(JSON.stringify(check.claims), { status: 200 })
          : new Response(JSON.stringify({ error: check.error }), { status: 401 });
      }
      if (url.endsWith('/api/oauth/revoke')) {
        if (body.jti) engine.revokeJti(body.jti);
        if (body.subject) engine.revokeAllForSubject(body.subject);
        return new Response(JSON.stringify({ revoked: true }), { status: 200 });
      }
      return new Response(JSON.stringify({ error: 'not found' }), { status: 404 });
    }) as typeof fetch;

    try {
      const sdk = new OneTapConnectClient({
        issuer,
        clientId: 'sk_live_sdktest1',
        redirectUri: 'https://partner.example/cb',
        scopes: ['openid', 'email'],
      });

      const discovery = await sdk.discover();
      assert.equal(discovery.issuer, issuer);

      const connected = await sdk.runPkceConnectFlow({ subject: 'u-sdk', email: 'sdk@example.com' });
      assert.equal(connected.userinfo.sub, 'u-sdk');
      assert.equal(connected.tokens.expires_in, 600);

      const rotated = await sdk.rotateRefreshToken(connected.tokens.refresh_token);
      assert.notEqual(rotated.refresh_token, connected.tokens.refresh_token);

      await sdk.revoke({ jti: rotated.jti });
      const checkAfter = await engine.verifyAccessToken(rotated.access_token);
      assert.equal(checkAfter.valid, false);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
