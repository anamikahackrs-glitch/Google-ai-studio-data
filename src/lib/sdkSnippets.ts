export type SdkPlatform =
  | 'web'
  | 'react'
  | 'node'
  | 'python'
  | 'swift'
  | 'kotlin'
  | 'oidc'
  | 'curl';

export interface SdkSnippetContext {
  issuerUrl: string;
  keyPrefix: string;
  scopes: string[];
  appName: string;
  callbackUrl: string;
  protocol: string;
}

export const SDK_PLATFORMS: { id: SdkPlatform; label: string; runtime: string }[] = [
  { id: 'web', label: 'Web (JS/TS)', runtime: 'Browser ES Module' },
  { id: 'react', label: 'React / Next.js', runtime: 'TypeScript Hook' },
  { id: 'node', label: 'Node.js', runtime: 'Express Middleware' },
  { id: 'python', label: 'Python', runtime: 'FastAPI / Requests' },
  { id: 'swift', label: 'iOS (Swift)', runtime: 'SwiftUI + Passkeys' },
  { id: 'kotlin', label: 'Android (Kotlin)', runtime: 'Credential Manager' },
  { id: 'oidc', label: 'OIDC / SAML 2.0', runtime: 'Enterprise IdP' },
  { id: 'curl', label: 'REST / cURL', runtime: 'HTTP / TLS 1.3' },
];

export function buildSdkSnippet(platform: SdkPlatform, ctx: SdkSnippetContext): string {
  const scopeStr = ctx.scopes.length ? ctx.scopes.join(' ') : 'openid profile email';
  const maskedKey = `${ctx.keyPrefix}_<YOUR_SECRET>`;

  switch (platform) {
    case 'web':
      return `// Universal Connect SDK — Web (ES Module / Zero-Knowledge Biometric SSO)
import { KeystoneConnect } from '@keystone/connect-sdk';

const keystone = new KeystoneConnect({
  issuer: '${ctx.issuerUrl}',
  apiKey: '${maskedKey}',
  callbackUrl: '${ctx.callbackUrl}',
  scopes: ${JSON.stringify(ctx.scopes.length ? ctx.scopes : ['openid', 'profile', 'email'])},
  biometric: 'preferred', // WebAuthn platform passkey with ECDSA fallback
  encryption: 'AES-256-GCM',
});

// Trigger one-click passwordless SSO login for ${ctx.appName}
const session = await keystone.connectOneTap({
  app: '${ctx.appName}',
  protocol: '${ctx.protocol}',
  zeroKnowledge: true,
});

console.log('Verified SSO subject:', session.user.sub);
console.log('Active scopes:', session.scopes);
// Instant global revocation from any device:
// await keystone.revokeSession(session.id);`;

    case 'react':
      return `// React / Next.js — One-Click Biometric SSO Button
import { useKeystoneSSO } from '@keystone/connect-react';

export function SignInWithKeystone() {
  const { connect, revoke, session, status } = useKeystoneSSO({
    issuer: '${ctx.issuerUrl}',
    apiKey: process.env.NEXT_PUBLIC_KEYSTONE_CLIENT_ID ?? '${ctx.keyPrefix}',
    scopes: ${JSON.stringify(ctx.scopes.length ? ctx.scopes : ['openid', 'email'])},
    allowBiometricFallback: true,
  });

  if (session) {
    return (
      <button onClick={() => revoke(session.id)}>
        Disconnect {session.user.email}
      </button>
    );
  }

  return (
    <button onClick={() => connect({ app: '${ctx.appName}' })} disabled={status === 'verifying'}>
      Continue with Keystone Passkey
    </button>
  );
}`;

    case 'node':
      return `// Node.js / Express — Verify Keystone API Keys & SSO Assertions
import express from 'express';
import crypto from 'node:crypto';

const app = express();
const KEYSTONE_ISSUER = '${ctx.issuerUrl}';
// Store your API key hash in env, never commit raw keys:
const EXPECTED_KEY_SHA256 = process.env.KEYSTONE_KEY_HASH ?? '';

export async function requireKeystoneSSO(req, res, next) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer sk_') && !auth.startsWith('Bearer ks_')) {
    return res.status(401).json({ error: 'Missing Keystone Bearer credential' });
  }
  const rawKey = auth.slice('Bearer '.length).trim();
  const digest = crypto.createHash('sha256').update(rawKey).digest('hex');

  if (!EXPECTED_KEY_SHA256 || digest.length !== EXPECTED_KEY_SHA256.length ||
      !crypto.timingSafeEqual(Buffer.from(digest), Buffer.from(EXPECTED_KEY_SHA256))) {
    return res.status(403).json({ error: 'Invalid or revoked Keystone API key' });
  }

  req.keystone = { issuer: KEYSTONE_ISSUER, scopes: '${scopeStr}'.split(' ') };
  return next();
}

app.get('/api/protected', requireKeystoneSSO, (req, res) => {
  res.json({ ok: true, sso: req.keystone });
});`;

    case 'python':
      return `# Python (FastAPI) — Zero-Knowledge Key Verification & Discovery
import hashlib, hmac, os, requests
from fastapi import FastAPI, Header, HTTPException

app = FastAPI()
ISSUER = "${ctx.issuerUrl}"
EXPECTED_SHA256 = os.environ.get("KEYSTONE_KEY_HASH", "")

# Fetch live OIDC discovery metadata
discovery = requests.get(f"{ISSUER}/api/sdk/openid-configuration", timeout=5).json()

@app.get("/v1/session")
def verify_sso(authorization: str = Header(...)):
    if not authorization.startswith(("Bearer sk_", "Bearer ks_")):
        raise HTTPException(status_code=401, detail="Invalid Bearer format")
    raw_key = authorization.removeprefix("Bearer ").strip()
    digest = hashlib.sha256(raw_key.encode()).hexdigest()
    if not EXPECTED_SHA256 or not hmac.compare_digest(digest, EXPECTED_SHA256):
        raise HTTPException(status_code=403, detail="Unauthorized or revoked key")
    return {"issuer": discovery["issuer"], "scopes": "${scopeStr}".split()}`;

    case 'swift':
      return `// iOS (SwiftUI) — Face ID / Touch ID Passkey Single Sign-On
import Foundation
import AuthenticationServices

final class KeystoneSSOClient {
    let issuer = URL(string: "${ctx.issuerUrl}")!
    let clientPrefix = "${ctx.keyPrefix}"

    func signInWithPasskey() async throws -> Data {
        var req = URLRequest(url: issuer.appendingPathComponent("api/sdk/verify"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let body: [String: Any] = [
            "keyPrefix": clientPrefix,
            "app": "${ctx.appName}",
            "scopes": "${scopeStr}".components(separatedBy: " ")
        ]
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, _) = try await URLSession.shared.data(for: req)
        return data
    }
}`;

    case 'kotlin':
      return `// Android (Kotlin) — Credential Manager Biometric SSO
package com.keystone.connect

import java.net.HttpURLConnection
import java.net.URL

object KeystoneSSO {
    private const val ISSUER = "${ctx.issuerUrl}"
    private const val KEY_PREFIX = "${ctx.keyPrefix}"

    fun verifySession(apiKey: String): Int {
        val conn = URL("$ISSUER/api/sdk/verify").openConnection() as HttpURLConnection
        conn.requestMethod = "POST"
        conn.setRequestProperty("Authorization", "Bearer $apiKey")
        conn.setRequestProperty("Content-Type", "application/json")
        conn.doOutput = true
        val payload = """{"app":"${ctx.appName}","prefix":"$KEY_PREFIX","scopes":"$scopeStr"}"""
        conn.outputStream.use { it.write(payload.toByteArray()) }
        return conn.responseCode
    }
}`;

    case 'oidc':
      return `{
  "issuer": "${ctx.issuerUrl}",
  "discovery_url": "${ctx.issuerUrl}/api/sdk/openid-configuration",
  "protocol": "${ctx.protocol}",
  "client_key_prefix": "${ctx.keyPrefix}",
  "redirect_uris": ["${ctx.callbackUrl}"],
  "scopes_supported": ${JSON.stringify(ctx.scopes.length ? ctx.scopes : ['openid', 'profile', 'email'])},
  "response_types_supported": ["code", "id_token"],
  "acr_values_supported": ["urn:keystone:biometric:zero-knowledge"],
  "token_endpoint_auth_methods_supported": ["private_key_jwt", "tls_client_auth"],
  "encryption": "AES-256-GCM",
  "transport": "TLS 1.3"
}`;

    case 'curl':
      return `# 1. Fetch live OIDC discovery document
curl -sS "${ctx.issuerUrl}/api/sdk/openid-configuration" | jq

# 2. Verify a Keystone API key & scoped SSO policy over TLS 1.3
curl -sS -X POST "${ctx.issuerUrl}/api/sdk/verify" \\
  -H "Authorization: Bearer ${maskedKey}" \\
  -H "Content-Type: application/json" \\
  -d '{
    "app": "${ctx.appName}",
    "protocol": "${ctx.protocol}",
    "scopes": ${JSON.stringify(ctx.scopes.length ? ctx.scopes : ['openid', 'email'])}
  }'`;
  }
}

export function buildDownloadableSdkFile(ctx: SdkSnippetContext): string {
  return `/**
 * Keystone Universal Connect SDK (Generated Client Adapter)
 * Issuer: ${ctx.issuerUrl}
 * Protocol: ${ctx.protocol} | Encryption: AES-256-GCM | Transport: TLS 1.3
 * Pass your raw API key from environment secrets — never hardcode secrets in source code.
 */

export interface KeystoneConnectOptions {
  issuer?: string;
  apiKey: string;
  scopes?: string[];
  callbackUrl?: string;
}

export class KeystoneConnect {
  private readonly issuer: string;
  private readonly apiKey: string;
  private readonly scopes: string[];
  private readonly callbackUrl: string;

  constructor(options: KeystoneConnectOptions) {
    this.issuer = (options.issuer || '${ctx.issuerUrl}').replace(/\\/+$/, '');
    this.apiKey = options.apiKey;
    this.scopes = options.scopes || ${JSON.stringify(ctx.scopes.length ? ctx.scopes : ['openid', 'profile', 'email'])};
    this.callbackUrl = options.callbackUrl || '${ctx.callbackUrl}';
  }

  async discover() {
    const res = await fetch(\`\${this.issuer}/api/sdk/openid-configuration\`);
    if (!res.ok) throw new Error(\`Discovery failed: \${res.status}\`);
    return res.json();
  }

  async verifyConnection(appName: string) {
    const res = await fetch(\`\${this.issuer}/api/sdk/verify\`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: \`Bearer \${this.apiKey}\`,
      },
      body: JSON.stringify({
        app: appName,
        protocol: '${ctx.protocol}',
        scopes: this.scopes,
        callbackUrl: this.callbackUrl,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Verification rejected');
    return data;
  }
}
`;
}
