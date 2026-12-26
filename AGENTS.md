# Keystone — Agent & Engineering Guide

## Project Structure
- `/src/crypto` — Zero-knowledge AES-256-GCM + PBKDF2-SHA256 client encryption, KMS envelope encryption, SHA-256 API key hashing (`sk_live_`/`sk_test_` and legacy `ks_`), HMAC-SHA256 webhook signing, ES256 JWT signing/verification, and audit hash-chaining.
- `/src/auth-idp` — OAuth 2.1 + OIDC PKCE (`S256`) authorization engine, rotating refresh token families with replay detection, instant JTI/subject revocation blocklist, and WebAuthn/P-256 passkey challenge-response registry.
- `/src/sdk` — Drop-in `<UniversalConnectButton />` component and `OneTapConnectClient`.
- `/src/threat-ai` — Deterministic anomaly scoring (impossible travel, IP velocity, device drift, API spikes).
- `/src/compliance` — Deny-by-default RBAC evaluator, SOC 2 Type II / GDPR / HIPAA / CCPA control mapper, and weekly report builder.
- `/src/dashboard` — Encrypted IndexedDB offline vault and queued audit storage.
- `/src/lib` — Firebase client setup, validation schemas, WebAuthn browser wrapper, encrypted local cache, catalog, and SDK snippet builders.
- `/src/components` — Dashboard views styled with Tailwind CSS (`Plus Jakarta Sans`, `DM Sans`, `JetBrains Mono`, dual light/dark theme).
- `/server.ts` — Express server mounting Vite middleware on port `3000` with OIDC, JWKS, KMS envelope, threat scoring, SSRF-guarded webhook signing, and server-side Gemini routes.
- `/firebase-blueprint.json`, `/firestore.rules`, `/firestore.rules.test.ts`, `/security_spec.md` — Database schema, deployed security rules, and adversarial Dirty Dozen test matrix.
- `/tests` — Automated Node test runner suites (`*.test.ts`).

## Security Invariants
- Never store plaintext API keys, raw vault secrets, or private passkey keys in Firestore, `localStorage`, or IndexedDB.
- Enforce `request.auth.token.email_verified == true` and `request.time` timestamps in `firestore.rules`; keep `auditLogs` append-only (`update, delete: if false`).
- Require PKCE `S256` on OAuth authorization requests and short-lived ES256 access tokens (600s TTL) paired with rotating refresh tokens.
- Keep Gemini API keys strictly server-side (`process.env.GEMINI_API_KEY`) and block private/loopback hosts on outbound webhooks.
- Do not set `X-Frame-Options` headers (breaks iframe preview) or call `window.alert`/`window.open`.

## Verification Commands
- Unit & integration tests: `npx tsx --test tests/*.test.ts`
- Type check: `npm run lint` (`tsc --noEmit`)
- Production build: `npm run build`
