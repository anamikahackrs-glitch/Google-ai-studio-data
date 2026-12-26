import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import type { Request, Response } from 'express';
import { ThreatGuard } from '../src/threat-ai/middleware.ts';
import { createRbacMiddleware, ImmutableAuditLedger } from '../src/compliance/auditLedger.ts';
import { verifyAuditHashChain } from '../src/crypto/engine.ts';

function mockReq(headers: Record<string, string>, path = '/api/compliance/export'): Request {
  return {
    path,
    method: 'POST',
    ip: '203.0.113.10',
    get: (name: string) => headers[name.toLowerCase()],
  } as unknown as Request;
}

function mockRes() {
  let statusCode = 200;
  let body: unknown = null;
  const res = {
    status(code: number) {
      statusCode = code;
      return res;
    },
    json(payload: unknown) {
      body = payload;
      return res;
    },
  } as unknown as Response;
  return { res, getStatus: () => statusCode, getBody: () => body };
}

describe('Phase 3: ThreatGuard Middleware & Immutable Alerting', () => {
  it('blocks impossible travel + brute force spikes and emits HMAC-signed security alerts', async () => {
    const ledger = new ImmutableAuditLedger();
    const guard = new ThreatGuard({
      threshold: 'high',
      signingSecret: 'whsec_phase3_test',
      baselineApiRequestsPerMinute: 10,
      knownDevices: ['fp-trusted-laptop'],
      onAlert: async (alert) => {
        await ledger.append({
          action: 'threat.auto_blocked',
          category: 'threats',
          severity: 'critical',
          actorEmail: alert.ip,
          target: alert.path,
          details: `Score=${alert.assessment.score}`,
        });
      },
    });

    // Establish benign baseline location (Tokyo)
    const ok = await guard.evaluateRequest({
      ip: '198.51.100.5',
      path: '/api/oauth/authorize',
      method: 'POST',
      deviceFingerprint: 'fp-trusted-laptop',
      lat: 35.6762,
      lon: 139.6503,
      failedAttemptsLast5Min: 0,
      nowMs: 1_000_000,
    });
    assert.equal(ok.blocked, false);
    assert.equal(ok.alert, null);

    // 10 minutes later, Frankfurt + unknown device + 12 failures => automatic block + alert
    const blocked = await guard.evaluateRequest({
      ip: '198.51.100.5',
      path: '/api/oauth/authorize',
      method: 'POST',
      deviceFingerprint: 'fp-unknown-bot',
      lat: 50.1109,
      lon: 8.6821,
      failedAttemptsLast5Min: 12,
      newCountry: true,
      nowMs: 1_600_000,
    });
    assert.equal(blocked.blocked, true);
    assert.ok(blocked.alert?.signature.startsWith('sha256='));
    assert.equal(guard.getAlerts().length, 1);
    assert.equal(ledger.getCount(), 1);

    const integrity = await ledger.verifyIntegrity();
    assert.equal(integrity.valid, true);
  });
});

describe('Phase 3: ImmutableAuditLedger & Granular RBAC Middleware', () => {
  it('maintains frozen append-only hash-chained entries and detects tampering', async () => {
    const ledger = new ImmutableAuditLedger();
    const e1 = await ledger.append({
      action: 'auth.login',
      category: 'auth',
      actorEmail: 'admin@keystone.test',
      target: 'SSO',
      details: 'Passkey login succeeded',
    });
    const e2 = await ledger.append({
      action: 'key.register',
      category: 'api_keys',
      actorEmail: 'admin@keystone.test',
      target: 'sk_live_abc',
      details: 'SHA-256 hash stored',
    });

    assert.equal(Object.isFrozen(e1), true);
    assert.equal(e2.prevHash, e1.entryHash);

    const ok = await ledger.verifyIntegrity();
    assert.equal(ok.valid, true);
    assert.equal(ok.checked, 2);

    // Simulate external tamper on a copied record list
    const tampered = ledger.getEntries().map((item, i) => (i === 0 ? { ...item, action: 'tampered' } : item));
    const check = await verifyAuditHashChain(tampered);
    assert.equal(check.valid, false);
    assert.equal(check.brokenAtIndex, 0);
  });

  it('denies unauthorized RBAC requests with 403 and logs denial to the immutable ledger', async () => {
    const ledger = new ImmutableAuditLedger();
    const middleware = createRbacMiddleware({
      requiredPermission: 'compliance:export',
      resolveRoles: (req) =>
        req.get('x-keystone-role') === 'auditor'
          ? [{ name: 'Auditor', permissions: ['compliance:export'] }]
          : [{ name: 'Viewer', permissions: ['apps:read'] }],
      auditLedger: ledger,
    });

    let nextCalled = false;
    const denied = mockRes();
    await middleware(mockReq({ 'x-keystone-role': 'viewer' }), denied.res, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(denied.getStatus(), 403);
    assert.equal(ledger.getCount(), 1);
    assert.equal(ledger.getEntries()[0].action, 'rbac.access_denied');

    const allowed = mockRes();
    await middleware(mockReq({ 'x-keystone-role': 'auditor' }), allowed.res, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
  });
});
