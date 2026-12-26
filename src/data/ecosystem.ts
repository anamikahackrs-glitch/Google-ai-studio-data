/**
 * /src/data/ecosystem.ts
 * Verified open-standards conformance matrix & curated reference GitHub repositories
 * for global third-party OAuth 2.1, OIDC, W3C WebAuthn, and Google Identity interoperability.
 */

export interface OpenStandardSpec {
  id: string;
  protocol: string;
  rfcOrSpec: string;
  endpoint: string;
  purpose: string;
  adoptedBy: string;
}

export interface ReferenceRepository {
  id: string;
  repo: string;
  url: string;
  category: 'OIDC / OAuth 2.1' | 'WebAuthn / Passkeys' | 'Identity Provider' | 'Google Identity';
  role: string;
  installHint: string;
}

export const OPEN_STANDARDS_ENDPOINTS: OpenStandardSpec[] = [
  {
    id: 'oidc-discovery',
    protocol: 'OpenID Connect Discovery',
    rfcOrSpec: 'OIDC Core 1.0',
    endpoint: '/.well-known/openid-configuration',
    purpose: 'Allows third-party apps to auto-discover authorization, token, userinfo, and revocation endpoints.',
    adoptedBy: 'Google, Apple, Microsoft, Okta',
  },
  {
    id: 'oauth21-metadata',
    protocol: 'OAuth 2.1 Server Metadata',
    rfcOrSpec: 'RFC 8414 + PKCE S256',
    endpoint: '/.well-known/oauth-authorization-server',
    purpose: 'Advertises mandatory PKCE S256, short-lived ES256 tokens, and rotating refresh token grants.',
    adoptedBy: 'IETF OAuth Working Group',
  },
  {
    id: 'jwks',
    protocol: 'JSON Web Key Set',
    rfcOrSpec: 'RFC 7517 (ES256)',
    endpoint: '/.well-known/jwks.json',
    purpose: 'Publishes public ECDSA P-256 verification keys so relying parties verify JWTs locally.',
    adoptedBy: 'All standard JWT/OIDC SDKs',
  },
  {
    id: 'webauthn-ror',
    protocol: 'WebAuthn Related Origins',
    rfcOrSpec: 'W3C WebAuthn Level 3',
    endpoint: '/.well-known/webauthn',
    purpose: 'Enables cross-domain passkey recognition for trusted relying-party web origins.',
    adoptedBy: 'Chrome, Safari, Edge, iOS, Android',
  },
];

export const REFERENCE_GITHUB_REPOS: ReferenceRepository[] = [
  {
    id: 'openid-client',
    repo: 'panva/openid-client',
    url: 'https://github.com/panva/openid-client',
    category: 'OIDC / OAuth 2.1',
    role: 'Certified OpenID Connect & OAuth 2.1 client for Node.js, Deno, Bun, and edge runtimes.',
    installHint: 'npm i openid-client',
  },
  {
    id: 'simplewebauthn',
    repo: 'MasterKale/SimpleWebAuthn',
    url: 'https://github.com/MasterKale/SimpleWebAuthn',
    category: 'WebAuthn / Passkeys',
    role: 'TypeScript-first W3C WebAuthn / FIDO2 passkey registration & verification toolkit.',
    installHint: 'npm i @simplewebauthn/browser @simplewebauthn/server',
  },
  {
    id: 'authjs',
    repo: 'nextauthjs/next-auth',
    url: 'https://github.com/nextauthjs/next-auth',
    category: 'OIDC / OAuth 2.1',
    role: 'Framework-agnostic Auth.js adapter supporting any OIDC issuer via /.well-known discovery.',
    installHint: 'npm i next-auth',
  },
  {
    id: 'ory-hydra',
    repo: 'ory/hydra',
    url: 'https://github.com/ory/hydra',
    category: 'Identity Provider',
    role: 'OpenID-certified OAuth 2.1 and OIDC server reference architecture for horizontal scale.',
    installHint: 'docker pull oryd/hydra',
  },
  {
    id: 'keycloak',
    repo: 'keycloak/keycloak',
    url: 'https://github.com/keycloak/keycloak',
    category: 'Identity Provider',
    role: 'Enterprise IAM reference for SAML 2.0, OIDC brokering, SCIM, and federation.',
    installHint: 'docker pull quay.io/keycloak/keycloak',
  },
  {
    id: 'google-auth-library',
    repo: 'googleapis/google-auth-library-nodejs',
    url: 'https://github.com/googleapis/google-auth-library-nodejs',
    category: 'Google Identity',
    role: 'Official Google OAuth 2.0 and ID token verification library for Node.js services.',
    installHint: 'npm i google-auth-library',
  },
];
