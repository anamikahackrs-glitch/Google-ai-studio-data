/**
 * /src/compliance/governance.ts
 * Granular RBAC Deny-by-Default Evaluator + SOC 2 Type II, GDPR, CCPA, and HIPAA
 * Control Mapping & Weekly Compliance Report Generator.
 */

export interface GovernanceRole {
  name: string;
  permissions: string[];
}

export function canPerformAction(
  roles: GovernanceRole[],
  requiredPermission: string
): boolean {
  if (!requiredPermission || roles.length === 0) return false;
  return roles.some(
    (r) =>
      Array.isArray(r.permissions) &&
      (r.permissions.includes('*') || r.permissions.includes(requiredPermission))
  );
}

export interface PolicySnapshot {
  mfaMandatory: boolean;
  biometricFallbackAllowed: boolean;
  sessionTimeoutMinutes: number;
  passwordExpiryDays: number;
  minPasswordLength: number;
  soc2Enforced: boolean;
  gdprEnforced: boolean;
  hipaaEnforced: boolean;
  ccpaEnforced: boolean;
  auditRetentionDays: number;
  zeroKnowledgeRequired: boolean;
  offlineCacheEncrypted: boolean;
}

export interface ComplianceControlResult {
  framework: 'SOC 2 Type II' | 'GDPR' | 'HIPAA' | 'CCPA';
  controlId: string;
  title: string;
  status: 'pass' | 'attention';
  evidence: string;
}

export function evaluateComplianceControls(params: {
  policy: PolicySnapshot;
  passkeyCount: number;
  wildcardKeyCount: number;
  nonExpiringKeyCount: number;
  httpEndpointCount: number;
  auditLogCount: number;
  auditChainValid: boolean;
}): ComplianceControlResult[] {
  const { policy } = params;
  return [
    {
      framework: 'SOC 2 Type II',
      controlId: 'CC6.1',
      title: 'Logical access & mandatory MFA',
      status: policy.mfaMandatory && params.passkeyCount > 0 ? 'pass' : 'attention',
      evidence: `MFA=${policy.mfaMandatory}, active passkeys=${params.passkeyCount}.`,
    },
    {
      framework: 'SOC 2 Type II',
      controlId: 'CC6.6',
      title: 'Least-privilege API keys & HTTPS boundary',
      status: params.wildcardKeyCount === 0 && params.httpEndpointCount === 0 ? 'pass' : 'attention',
      evidence: `Wildcard keys=${params.wildcardKeyCount}, HTTP endpoints=${params.httpEndpointCount}.`,
    },
    {
      framework: 'SOC 2 Type II',
      controlId: 'CC7.2',
      title: 'Cryptographically chained immutable audit trail',
      status: params.auditChainValid && params.auditLogCount > 0 ? 'pass' : 'attention',
      evidence: `Entries=${params.auditLogCount}, chain valid=${params.auditChainValid}.`,
    },
    {
      framework: 'GDPR',
      controlId: 'Art. 32',
      title: 'Encryption of personal data at rest & offline',
      status: policy.zeroKnowledgeRequired && policy.offlineCacheEncrypted ? 'pass' : 'attention',
      evidence: `AES-256-GCM vault=${policy.zeroKnowledgeRequired}, encrypted cache=${policy.offlineCacheEncrypted}.`,
    },
    {
      framework: 'GDPR',
      controlId: 'Art. 5(1)(e)',
      title: 'Defined audit retention & storage limitation',
      status: policy.gdprEnforced && policy.auditRetentionDays <= 1095 ? 'pass' : 'attention',
      evidence: `GDPR flag=${policy.gdprEnforced}, retention=${policy.auditRetentionDays}d.`,
    },
    {
      framework: 'HIPAA',
      controlId: '§164.312(a)(2)(iii)',
      title: 'Automatic logoff / session timeout',
      status: policy.sessionTimeoutMinutes <= 30 ? 'pass' : 'attention',
      evidence: `Session idle timeout=${policy.sessionTimeoutMinutes} min.`,
    },
    {
      framework: 'HIPAA',
      controlId: '§164.312(a)(2)(iv)',
      title: 'Encryption & decryption safeguards',
      status: policy.hipaaEnforced && policy.zeroKnowledgeRequired ? 'pass' : 'attention',
      evidence: `HIPAA profile=${policy.hipaaEnforced}, ZK encryption=${policy.zeroKnowledgeRequired}.`,
    },
    {
      framework: 'CCPA',
      controlId: '§1798.150',
      title: 'Reasonable credential rotation & security procedures',
      status: policy.ccpaEnforced && params.nonExpiringKeyCount === 0 ? 'pass' : 'attention',
      evidence: `CCPA profile=${policy.ccpaEnforced}, non-expiring keys=${params.nonExpiringKeyCount}.`,
    },
  ];
}

export interface WeeklyComplianceReport {
  reportTitle: string;
  generatedAt: string;
  workspaceOwner: string;
  summary: {
    controlsPassed: number;
    controlsTotal: number;
    auditEventCount: number;
    auditChainHeadHash: string;
    encryptionStandard: string;
    transportStandard: string;
  };
  controls: ComplianceControlResult[];
  activePolicy: PolicySnapshot;
}

export function buildWeeklyComplianceReport(params: {
  workspaceEmail: string;
  policy: PolicySnapshot;
  controls: ComplianceControlResult[];
  auditHeadHash: string;
  auditEventCount: number;
}): WeeklyComplianceReport {
  const passed = params.controls.filter((c) => c.status === 'pass').length;
  return {
    reportTitle: 'Keystone Weekly Enterprise Compliance Report',
    generatedAt: new Date().toISOString(),
    workspaceOwner: params.workspaceEmail,
    summary: {
      controlsPassed: passed,
      controlsTotal: params.controls.length,
      auditEventCount: params.auditEventCount,
      auditChainHeadHash: params.auditHeadHash,
      encryptionStandard: 'AES-256-GCM + Argon2id (PBKDF2 legacy) + KMS Envelope + PASETO v4/ES256',
      transportStandard: 'TLS 1.3 (Proxy) + HSTS',
    },
    controls: params.controls,
    activePolicy: params.policy,
  };
}
