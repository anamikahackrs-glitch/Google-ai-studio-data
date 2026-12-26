/**
 * Phase 0 Firestore Rules Security Test Specification
 * Covers all 12 adversarial "Dirty Dozen" payloads defined in security_spec.md.
 * Run against Firebase Local Emulator Suite (`firebase emulators:exec`).
 */

export const DIRTY_DOZEN_CASES = [
  { id: 1, name: 'Cross-Tenant Read', path: '/users/userA/apiKeys/key1', actor: 'userB', op: 'GET', expected: 'PERMISSION_DENIED' },
  { id: 2, name: 'Shadow Field Injection', path: '/users/userA/apps/app1', actor: 'userA', op: 'CREATE', payload: { isAdminApproved: true }, expected: 'PERMISSION_DENIED' },
  { id: 3, name: 'Email Spoofing (unverified)', path: '/users/other/auditLogs', actor: 'unverified_admin_email', op: 'LIST', expected: 'PERMISSION_DENIED' },
  { id: 4, name: 'Role Escalation on Create', path: '/users/userB', actor: 'userB', op: 'CREATE', payload: { role: 'admin' }, expected: 'PERMISSION_DENIED' },
  { id: 5, name: 'Role Escalation on Update', path: '/users/userB', actor: 'userB', op: 'UPDATE', payload: { role: 'admin' }, expected: 'PERMISSION_DENIED' },
  { id: 6, name: 'Raw Key Storage Attempt', path: '/users/userA/apiKeys/k_bad', actor: 'userA', op: 'CREATE', payload: { keyHash: 'ks_live_plaintext_secret' }, expected: 'PERMISSION_DENIED' },
  { id: 7, name: 'Audit Log Tampering', path: '/users/userA/auditLogs/log1', actor: 'userA', op: 'DELETE', expected: 'PERMISSION_DENIED' },
  { id: 8, name: 'ID Poisoning (1500 chars)', path: `/users/userA/apps/${'a'.repeat(1500)}`, actor: 'userA', op: 'CREATE', expected: 'PERMISSION_DENIED' },
  { id: 9, name: 'Client Timestamp Forgery', path: '/users/userA/auditLogs/log2', actor: 'userA', op: 'CREATE', payload: { createdAt: '2020-01-01T00:00:00Z' }, expected: 'PERMISSION_DENIED' },
  { id: 10, name: 'Terminal State Resurrection', path: '/users/userA/apiKeys/revoked_key', actor: 'userA', op: 'UPDATE', payload: { status: 'active' }, expected: 'PERMISSION_DENIED' },
  { id: 11, name: 'XSS Endpoint Injection', path: '/users/userA/apps/bad_url', actor: 'userA', op: 'CREATE', payload: { endpointUrl: 'javascript:alert(1)' }, expected: 'PERMISSION_DENIED' },
  { id: 12, name: 'Unauthenticated List Scraping', path: '/users/userA/vaultItems', actor: 'anonymous', op: 'LIST', expected: 'PERMISSION_DENIED' },
] as const;
