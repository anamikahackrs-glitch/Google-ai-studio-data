# Keystone — Complete Project Handoff for Google Antigravity

This document gives Google Antigravity (or any IDE/agent opening this repository) complete visibility into Keystone's requirements, architecture, source files, database schema, security rules, endpoints, tests, and remaining external setup items.

> **Important:** AI Studio chat history is stored inside AI Studio and cannot be linked directly to a separate Google Antigravity account. Syncing this repository to GitHub (via the **GitHub** panel in AI Studio) and opening the repo in Antigravity transfers **every file, schema, rule, test, and this complete handoff document**.

---

## 1. Project Identity & Environment
- **App Name:** Keystone (`metadata.json`)
- **Purpose:** Unified One-Tap SSO & Identity Hub implementing open global standards (OAuth 2.1 + PKCE `S256`, OpenID Connect Core 1.0, W3C WebAuthn / FIDO2), zero-knowledge AES-256-GCM + Argon2id encryption, encrypted offline caching, AI-assisted threat detection, and SOC 2 Type II / GDPR / HIPAA / CCPA compliance tooling.
- **Stack:** React 19 + TypeScript + Vite 8 + Tailwind CSS v4 + Express (`server.ts`, port `3000`) + Firebase Auth & Cloud Firestore.
- **Owner / Admin Email:** `anamikahackrs@gmail.com` (overridable via `KEYSTONE_ADMIN_EMAIL`)
- **Firebase Project ID:** `bubbly-producer-ntpdm`
- **Firestore Database ID:** `ai-studio-82675919-fefa-4ba5-b336-7460a4827f2d` (named database — **not** `(default)`)
- **OAuth Brand:** `Anamika Gaur's Apps`
- **Configured Google Workspace Read-Only Scopes:**
  - `https://www.googleapis.com/auth/userinfo.email`
  - `https://www.googleapis.com/auth/userinfo.profile`
  - `https://www.googleapis.com/auth/drive.metadata.readonly`
  - `https://www.googleapis.com/auth/calendar.readonly`
  - `https://www.googleapis.com/auth/gmail.metadata`
  - `https://www.googleapis.com/auth/contacts.readonly`
- **Note on Firestore access:** `firebase-applet-config.json` contains both `oAuthClientId` and `firestoreDatabaseId`. Keep both fields intact. In browser preview contexts, `/src/lib/firebase.ts` enables `experimentalForceLongPolling: true` and uses a REST 404 probe so transient WebChannel drops do not emit misleading config errors.

---

## 2. Requirements History (Chronological Summary)
1. Connect open-standards GitHub-style ecosystem patterns and Google trusted read-only connectors (`Drive`, `Calendar`, `Gmail`, `Contacts`) using **OAuth 2.1**, **OpenID Connect (OIDC)**, and **W3C WebAuthn** so third-party apps can trust Keystone without proprietary logins.
2. Implement passwordless biometric authentication, zero-knowledge encryption, and encrypted local offline caching (AES-256-GCM, TLS 1.3) aligned with GDPR, HIPAA, SOC 2 Type II, and CCPA.
3. Fix Firestore offline/preview `code=unavailable` connection handling.
4. Close all code-level gaps end-to-end:
   - Real **Argon2id** KDF (`@noble/hashes/argon2.js`) with backward-compatible PBKDF2-SHA256 decryption.
   - Real **PASETO v4.public** (Ed25519) + **ES256 JWT** (`id_token` + `nonce`) issuance and verification.
   - Real **`@simplewebauthn/server` & `@simplewebauthn/browser`** FIDO2 CBOR passkey registration/assertion.
   - Real **envelope-encrypted persistent server store** (`.data/keystone-store.enc.json`, gitignored) via unified **`KmsProvider`** (`gcp-cloud-kms` | `env:KMS_MASTER_KEY` | `local-file-kms`).
   - Real **Firebase RS256 ID token verification** + server RBAC + HMAC-signed `HttpOnly; Secure; SameSite=None; Partitioned` `ks_session` cookie protecting `/oauth/authorize` and `/oauth/authorize/decision`.
   - Real **sliding-window API key rate limiting** (in-memory + optional multi-instance **Redis RESP2** client via `REDIS_URL`).
   - Real **outbound HMAC-SHA256 signed webhooks** (DNS/IP SSRF-guarded) and **email delivery** (`Resend API` via `RESEND_API_KEY` or HTTPS relay webhook via `ALERT_EMAIL_WEBHOOK_URL`).
   - Automated **7-day weekly compliance report scheduler** + UI + `/api/compliance/reports` & `/run-now`.
   - **SHA-256 hash-chained Firestore `auditLogs`** (`prevHash`/`entryHash`) with deployed `firestore.rules`.
   - Public Google OAuth verification pages (`/privacy` with Limited Use statement, `/terms`, `/.well-known/security.txt`) and live `/api/readiness` checklist UI.

---

## 3. Repository Map
### Root Files
- `server.ts` — Express + Vite dev/prod entry point (port `3000`)
- `AGENTS.md` — Engineering rules & security invariants
- `security_spec.md` — Adversarial Dirty Dozen security matrix
- `firebase-blueprint.json` — Firestore schema specification
- `firestore.rules` — Deployed Firestore security rules (strict owner-only, `email_verified == true`, append-only `auditLogs` allowing optional 64-char hex `prevHash`/`entryHash`)
- `firestore.rules.test.ts` — Rules invariant test definitions
- `firebase-applet-config.json` — Firebase & OAuth client configuration (do not overwrite)
- `.env.example` — Documents all optional runtime env vars (no secrets)

### Core Modules (`src/`)
- `src/crypto/` — `engine.ts` (AES-256-GCM, Argon2id/PBKDF2, KMS envelope, SHA-256, HMAC, audit chains), `jwt.ts` (ES256), `paseto.ts` (PASETO v4.public), `kmsProvider.ts` (GCP Cloud KMS / env / local file KEK)
- `src/auth-idp/` — `oauth.ts` (OAuth 2.1 + PKCE S256 + refresh token rotation + `id_token`), `apiKeys.ts` (SHA-256 hashed keys + sliding-window rate limiter), `passkey.ts`, `webauthnServer.ts` (`@simplewebauthn/server`), `firebaseTokenVerifier.ts` (RS256 JWKS + RBAC middleware), `persistentStore.ts` (AES-256-GCM envelope-encrypted disk store)
- `src/sdk/` — `index.ts` barrel export, `client.ts` (`OneTapConnectClient`), `UniversalConnectButton.tsx`
- `src/threat-ai/` — `scoring.ts` (Haversine impossible travel, velocity, device drift, API spike), `middleware.ts` (`ThreatGuard` alerting)
- `src/compliance/` — `auditLedger.ts` (frozen append-only hash-chained ledger + RBAC middleware), `governance.ts` (SOC 2 / GDPR / HIPAA / CCPA control evaluator & weekly report builder)
- `src/dashboard/` — `indexedDbStore.ts` (encrypted offline IndexedDB vault + queued audit sync)
- `src/lib/` — `firebase.ts`, `firestoreStore.ts`, `apiClient.ts` (`authFetch`), `googleWorkspace.ts`, `offlineCache.ts`, `webauthn.ts`, `webhookSender.ts` (SSRF-guarded HMAC POST), `emailSender.ts` (Resend / HTTPS relay), `redisClient.ts` (zero-dep RESP2 client), `sdkSnippets.ts`, `validation.ts`, `crypto.ts`
- `src/components/` — `OverviewView`, `AppsView`, `OAuthClientsPanel`, `GoogleWorkspacePanel`, `KeysAndSdkView`, `SessionsView`, `VaultView`, `PoliciesRbacView`, `ThreatsView`, `ComplianceAuditView`, `SignedOutGate`, `ErrorBoundary`
- `src/data/` — `catalog.ts`, `ecosystem.ts`

### Automated Test Suites (`tests/` — 45/45 passing across 13 suites)
- `argon2-paseto.test.ts`
- `auth-idp.test.ts`
- `compliance.test.ts`
- `crypto.test.ts`
- `offline-cache.test.ts`
- `passkey.test.ts`
- `phase3.test.ts`
- `production-adapters.test.ts`
- `sdk-keys.test.ts`
- `server-hardening.test.ts`
- `threat-ai.test.ts`

---

## 4. Firestore Database Collections (`/users/{userId}/...`)
All collections enforce owner-only access (`request.auth.uid == userId && request.auth.token.email_verified == true`), `hasOnly(...)` schema validation, and `request.time` timestamp checks:
- `/users/{userId}` — `UserProfile`
- `/users/{userId}/apps/{appId}` — `ConnectedApp`
- `/users/{userId}/apiKeys/{keyId}` — `ApiKeyRecord` (prefix + SHA-256 hash only)
- `/users/{userId}/sessions/{sessionId}` — `SessionRecord`
- `/users/{userId}/vaultItems/{itemId}` — `VaultItem` (AES-256-GCM ciphertext + IV + salt only)
- `/users/{userId}/passkeys/{passkeyId}` — `PasskeyRecord` (public metadata only)
- `/users/{userId}/policies/{policyId}` — `SecurityPolicy`
- `/users/{userId}/roles/{roleId}` — `RbacRole`
- `/users/{userId}/threats/{threatId}` — `ThreatAlert`
- `/users/{userId}/auditLogs/{logId}` — `AuditLog` (append-only; `update, delete: if false`; optional 64-char hex `prevHash` & `entryHash`)

---

## 5. Key Server Endpoints (`server.ts`)
- **Discovery & Legal:** `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`, `/.well-known/jwks.json`, `/.well-known/webauthn`, `/.well-known/security.txt`, `/privacy`, `/terms`
- **Health & Readiness:** `GET /api/health`, `GET /api/readiness` (Bearer auth required)
- **Session & OAuth 2.1:** `POST/DELETE /api/auth/session`, `GET /oauth/authorize`, `POST /oauth/authorize/decision`, `POST /api/oauth/authorize`, `POST /api/oauth/token`, `GET /api/oauth/userinfo`, `POST /api/oauth/revoke`, `/api/oauth/clients`
- **Passkeys & WebAuthn:** `/api/passkeys/register`, `/api/passkeys/webauthn/*` (`@simplewebauthn/server` CBOR flows)
- **API Keys & KMS:** `POST /api/keys/register`, `POST /api/keys/revoke`, `POST /api/sdk/verify` (rate-limit headers; Redis when configured), `POST /api/kms/envelope-seal`
- **Threats, Webhooks & Email:** `POST /api/threats/score`, `GET/POST /api/threats/webhook-config`, `POST /api/threats/webhook-test`, `POST /api/threats/email-test`, `GET /api/threats/alerts`
- **Audit & Compliance:** `GET /api/audit/ledger`, `GET /api/audit/verify`, `GET /api/compliance/reports`, `POST /api/compliance/reports/run-now`, `POST /api/compliance/export`
- **Server-Side AI Analysis:** `POST /api/ai/threat-analyze`, `POST /api/ai/compliance-audit`, `POST /api/ai/doc-analyze` (Gemini key strictly server-side via `process.env.GEMINI_API_KEY`)

---

## 6. Commands for Antigravity
```bash
npm install
npx tsx --test tests/*.test.ts   # 45 tests / 13 suites
npm run lint                     # tsc --noEmit
npm run build                    # Vite production bundle
npm run start                    # Express server on port 3000
```

## 7. Optional External Setup (Env Vars — See `.env.example`)
All code paths run out of the box locally; configure these only when promoting to external cloud infrastructure:
- `GEMINI_API_KEY` — Server-side Gemini AI endpoints
- `KMS_MASTER_KEY` or `GCP_KMS_KEY_RESOURCE` (+ optional `GCP_KMS_ACCESS_TOKEN`) — External/Cloud KMS envelope encryption
- `REDIS_URL` (`redis://` or `rediss://`) — Multi-instance distributed rate limiting
- `RESEND_API_KEY` + `ALERT_FROM_EMAIL` (or `ALERT_EMAIL_WEBHOOK_URL`) — Threat alert & weekly compliance report emails
- `WEBHOOK_SIGNING_SECRET` — External HMAC-SHA256 signing secret
- `SECURITY_CONTACT_EMAIL` — Published in `/.well-known/security.txt`, `/privacy`, and `/terms`
- `KEYSTONE_ADMIN_EMAIL` — Verified Firebase email granted `security_admin` RBAC role
- Submit your deployed `/privacy` and `/terms` URLs in Google Cloud Console when applying for public Google OAuth app verification.

## 8. Files Intentionally Excluded from Sync
- `.data/` (gitignored) — contains runtime encrypted store (`keystone-store.enc.json`) and local key (`.kms-local-key`). Never commit `.data/` or `.env`.
- Live Firestore user documents live in Cloud Firestore (`bubbly-producer-ntpdm` / `ai-studio-82675919-fefa-4ba5-b336-7460a4827f2d`), not in local repo files. In Antigravity, connect using Firebase CLI / Console with your Google account `anamikahackrs@gmail.com`.
