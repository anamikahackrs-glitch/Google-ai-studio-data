/**
 * /src/sdk/client.ts
 * One-Tap Connect TypeScript SDK for third-party web, mobile, and backend apps.
 * Executes real OAuth 2.1 Authorization Code + PKCE (S256), token rotation, and instant revocation.
 */

import { generatePkcePair } from '../auth-idp/oauth.ts';

export interface TokenBundle {
  token_type: 'Bearer';
  access_token: string;
  refresh_token: string;
  expires_in: number;
  scope: string;
  jti: string;
  family_id: string;
}

export class OneTapConnectClient {
  private readonly issuer: string;
  private readonly clientId: string;
  private readonly redirectUri: string;
  private readonly scopes: string[];

  constructor(options: {
    issuer: string;
    clientId: string;
    redirectUri: string;
    scopes?: string[];
  }) {
    this.issuer = options.issuer.replace(/\/+$/, '');
    this.clientId = options.clientId;
    this.redirectUri = options.redirectUri;
    this.scopes = options.scopes ?? ['openid', 'profile', 'email'];
  }

  async discover() {
    const res = await fetch(`${this.issuer}/api/sdk/openid-configuration`);
    if (!res.ok) throw new Error(`OIDC discovery failed (${res.status})`);
    return res.json();
  }

  async runPkceConnectFlow(params: { subject: string; email: string }): Promise<{
    tokens: TokenBundle;
    userinfo: Record<string, unknown>;
    pkceChallenge: string;
  }> {
    const pkce = await generatePkcePair();

    const authRes = await fetch(`${this.issuer}/api/oauth/authorize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_id: this.clientId,
        redirect_uri: this.redirectUri,
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        scope: this.scopes.join(' '),
        subject: params.subject,
        email: params.email,
      }),
    });
    const authData = await authRes.json();
    if (!authRes.ok) throw new Error(authData.error || 'Authorization request failed');

    const tokenRes = await fetch(`${this.issuer}/api/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'authorization_code',
        code: authData.code,
        client_id: this.clientId,
        redirect_uri: this.redirectUri,
        code_verifier: pkce.verifier,
      }),
    });
    const tokens = (await tokenRes.json()) as TokenBundle & { error?: string };
    if (!tokenRes.ok) throw new Error(tokens.error || 'Token exchange failed');

    const infoRes = await fetch(`${this.issuer}/api/oauth/userinfo`, {
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    const userinfo = (await infoRes.json()) as Record<string, unknown> & { error?: string };
    if (!infoRes.ok) throw new Error(String(userinfo.error || 'UserInfo verification failed'));

    return { tokens, userinfo, pkceChallenge: pkce.challenge };
  }

  async rotateRefreshToken(refreshToken: string): Promise<TokenBundle> {
    const res = await fetch(`${this.issuer}/api/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'refresh_token',
        refresh_token: refreshToken,
      }),
    });
    const data = (await res.json()) as TokenBundle & { error?: string };
    if (!res.ok) throw new Error(data.error || 'Refresh token rotation failed');
    return data;
  }

  async revoke(params: { jti?: string; subject?: string }) {
    const res = await fetch(`${this.issuer}/api/oauth/revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Revocation failed');
    return data;
  }
}
