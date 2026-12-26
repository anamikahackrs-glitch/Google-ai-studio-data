import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildWeeklyComplianceReport,
  canPerformAction,
  evaluateComplianceControls,
  type PolicySnapshot,
} from '../src/compliance/governance.ts';

const compliantPolicy: PolicySnapshot = {
  mfaMandatory: true,
  biometricFallbackAllowed: true,
  sessionTimeoutMinutes: 15,
  passwordExpiryDays: 90,
  minPasswordLength: 14,
  soc2Enforced: true,
  gdprEnforced: true,
  hipaaEnforced: true,
  ccpaEnforced: true,
  auditRetentionDays: 365,
  zeroKnowledgeRequired: true,
  offlineCacheEncrypted: true,
};

describe('RBAC Governance & Compliance Reporting', () => {
  it('enforces deny-by-default RBAC and rejects privilege escalation', () => {
    const viewer = [{ name: 'Viewer', permissions: ['apps:read', 'audit:read'] }];
    assert.equal(canPerformAction([], 'apps:read'), false);
    assert.equal(canPerformAction(viewer, 'apps:read'), true);
    assert.equal(canPerformAction(viewer, 'keys:create'), false);
    assert.equal(canPerformAction(viewer, 'policies:write'), false);

    const admin = [{ name: 'Security Admin', permissions: ['*'] }];
    assert.equal(canPerformAction(admin, 'policies:write'), true);
  });

  it('passes all SOC 2, GDPR, HIPAA, and CCPA controls when hardened', () => {
    const controls = evaluateComplianceControls({
      policy: compliantPolicy,
      passkeyCount: 2,
      wildcardKeyCount: 0,
      nonExpiringKeyCount: 0,
      httpEndpointCount: 0,
      auditLogCount: 15,
      auditChainValid: true,
    });
    assert.equal(controls.length, 8);
    assert.equal(controls.every((c) => c.status === 'pass'), true);
  });

  it('flags attention findings on weak policies, wildcard keys, HTTP endpoints, and invalid audit chains', () => {
    const controls = evaluateComplianceControls({
      policy: {
        ...compliantPolicy,
        mfaMandatory: false,
        sessionTimeoutMinutes: 120,
        gdprEnforced: false,
        hipaaEnforced: false,
        ccpaEnforced: false,
        zeroKnowledgeRequired: false,
      },
      passkeyCount: 0,
      wildcardKeyCount: 1,
      nonExpiringKeyCount: 2,
      httpEndpointCount: 1,
      auditLogCount: 4,
      auditChainValid: false,
    });
    assert.equal(controls.every((c) => c.status === 'attention'), true);
  });

  it('builds a structured weekly compliance report with head hash summary', () => {
    const controls = evaluateComplianceControls({
      policy: compliantPolicy,
      passkeyCount: 1,
      wildcardKeyCount: 0,
      nonExpiringKeyCount: 0,
      httpEndpointCount: 0,
      auditLogCount: 5,
      auditChainValid: true,
    });
    const report = buildWeeklyComplianceReport({
      workspaceEmail: 'owner@keystone.test',
      policy: compliantPolicy,
      controls,
      auditHeadHash: 'a'.repeat(64),
      auditEventCount: 5,
    });
    assert.equal(report.summary.controlsPassed, 8);
    assert.equal(report.summary.controlsTotal, 8);
    assert.equal(report.summary.auditChainHeadHash, 'a'.repeat(64));
    assert.equal(report.workspaceOwner, 'owner@keystone.test');
  });
});
