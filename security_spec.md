# Keystone Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. **Strict Tenant Isolation**: Every document under `/users/{userId}/...` belongs exclusively to `{userId}` (`request.auth.uid == userId` and `data.ownerId == request.auth.uid`), with verified-email admin override only for `anamikahackrs@gmail.com` (`email_verified == true`) or explicit `/admins/{uid}` docs.
2. **Zero Plaintext Secrets**: `apiKeys` strictly require a 64-character lowercase hex SHA-256 `keyHash` and `ks_live_`/`ks_test_` `prefix`. `vaultItems` only store AES-256-GCM `ciphertext`, `iv`, and `salt`.
3. **Immutable Audit Trail**: `auditLogs` are strictly append-only (`allow update: if false; allow delete: if false;`).
4. **No Self-Privilege Escalation**: Users cannot create or mutate their own `role` to `admin` or `owner` unless verified as bootstrapped admin.
5. **Temporal Integrity**: All `createdAt` and `updatedAt` fields strictly require `== request.time`.
6. **Terminal State Lock**: Revoked API keys, revoked sessions, and revoked passkeys cannot be resurrected back to `active` by non-admins.
7. **Strict URL Validation**: Connected app `endpointUrl` must match `^https?://.+` (blocks `javascript:` and `data:` schemes).
8. **Size & Key Hygiene**: Every string has an explicit `.size()` cap, every array is bounded (`<= 12` or `<= 16`), every document ID matches `^[a-zA-Z0-9_\-]+$`, and every `create` enforces `hasAll` + `hasOnly`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Cross-Tenant Read**: User B attempts `GET /users/userA/apiKeys/key1` -> `PERMISSION_DENIED`.
2. **Shadow Field Injection**: User A creates `/users/userA/apps/app1` with extra field `isAdminApproved: true` -> `PERMISSION_DENIED` (blocked by `hasOnly`).
3. **Email Spoofing**: Unverified token (`email_verified: false`) claiming `anamikahackrs@gmail.com` reads `/users/other/auditLogs` -> `PERMISSION_DENIED`.
4. **Role Escalation on Create**: Standard user creates `/users/userB` with `role: "admin"` -> `PERMISSION_DENIED`.
5. **Role Escalation on Update**: Standard user updates `/users/userB` changing `role` to `"admin"` -> `PERMISSION_DENIED` (blocked by `affectedKeys().hasOnly(...)`).
6. **Raw Key Storage Attempt**: Creating an `apiKeys` doc with `keyHash: "ks_live_plaintext_secret"` -> `PERMISSION_DENIED` (fails 64-hex SHA-256 regex).
7. **Audit Log Tampering**: User A tries `UPDATE` or `DELETE` on `/users/userA/auditLogs/log1` -> `PERMISSION_DENIED`.
8. **ID Poisoning**: Creating `/users/userA/apps/<1500-char-junk>` -> `PERMISSION_DENIED` (fails `isValidId`).
9. **Client Timestamp Forgery**: Creating `/users/userA/auditLogs/log2` with `createdAt` set to year 2020 -> `PERMISSION_DENIED` (fails `== request.time`).
10. **Terminal State Resurrection**: Updating a `revoked` API key back to `status: "active"` -> `PERMISSION_DENIED`.
11. **XSS Endpoint Injection**: Connecting an app with `endpointUrl: "javascript:alert(1)"` -> `PERMISSION_DENIED` (fails `^https?://.+`).
12. **Unauthenticated List Scraping**: Signed-out caller lists `/users/userA/vaultItems` -> `PERMISSION_DENIED`.
