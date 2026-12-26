export type AppCategory = 'productivity' | 'cloud' | 'security' | 'finance' | 'ai' | 'custom';
export type SsoProtocol = 'OIDC' | 'SAML 2.0' | 'OAuth 2.0' | 'API Bearer' | 'Custom';
export type ThreatSeverity = 'low' | 'medium' | 'high' | 'critical';
export type AuditCategory =
  | 'auth'
  | 'apps'
  | 'api_keys'
  | 'sessions'
  | 'vault'
  | 'policies'
  | 'rbac'
  | 'threats'
  | 'compliance';

export type NavSection =
  | 'overview'
  | 'apps'
  | 'keys'
  | 'vault'
  | 'threats'
  | 'sessions'
  | 'policies'
  | 'compliance'
  | 'audit';

export interface CatalogApp {
  id: string;
  name: string;
  vendor: string;
  category: AppCategory;
  protocol: SsoProtocol;
  endpointUrl: string;
  description: string;
  defaultScopes: string[];
  accentColor: string;
  monogram: string;
}

export interface UserProfile {
  uid: string;
  email: string;
  displayName: string;
  photoUrl?: string;
  role: 'owner' | 'admin' | 'member';
  mfaEnabled: boolean;
  passkeyCount: number;
  vaultInitialized: boolean;
  vaultKeyFingerprint?: string;
  lastLoginAt?: unknown;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface ConnectedApp {
  id: string;
  ownerId: string;
  catalogId: string;
  name: string;
  category: AppCategory;
  protocol: SsoProtocol;
  endpointUrl: string;
  status: 'connected' | 'revoked' | 'paused';
  scopes: string[];
  encryptedConfig?: string;
  ssoClientId?: string;
  lastSyncAt?: unknown;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface ApiKeyRecord {
  id: string;
  ownerId: string;
  name: string;
  prefix: string;
  keyHash: string;
  environment: 'production' | 'sandbox';
  status: 'active' | 'revoked' | 'expired';
  scopes: string[];
  rateLimitPerMin: number;
  allowedIps?: string;
  expiresAt?: string;
  lastUsedAt?: string;
  usageCount: number;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface SessionRecord {
  id: string;
  ownerId: string;
  deviceLabel: string;
  authMethod: 'google_oauth' | 'webauthn_passkey' | 'trusted_device_fallback' | 'sso_token';
  browserInfo?: string;
  ipAddress?: string;
  location?: string;
  status: 'active' | 'revoked' | 'expired';
  isCurrent: boolean;
  expiresAt?: string;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface VaultItem {
  id: string;
  ownerId: string;
  label: string;
  category: 'login' | 'api_secret' | 'ssh_key' | 'recovery_note' | 'certificate';
  ciphertext: string;
  iv: string;
  salt: string;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface PasskeyRecord {
  id: string;
  ownerId: string;
  label: string;
  credentialId: string;
  authenticatorType: 'platform_biometric' | 'security_key' | 'trusted_device_fallback';
  status: 'active' | 'revoked';
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface SecurityPolicy {
  ownerId: string;
  mfaMandatory: boolean;
  biometricFallbackAllowed: boolean;
  sessionTimeoutMinutes: number;
  passwordExpiryDays: number;
  minPasswordLength: number;
  threatAutoBlockThreshold: ThreatSeverity;
  soc2Enforced: boolean;
  gdprEnforced: boolean;
  hipaaEnforced: boolean;
  ccpaEnforced: boolean;
  auditRetentionDays: number;
  zeroKnowledgeRequired: boolean;
  offlineCacheEncrypted: boolean;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface RbacRole {
  id: string;
  ownerId: string;
  name: string;
  description: string;
  permissions: string[];
  isSystem: boolean;
  memberCount: number;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface ThreatAlert {
  id: string;
  ownerId: string;
  title: string;
  severity: ThreatSeverity;
  source: string;
  indicator: string;
  verdict: 'benign' | 'suspicious' | 'malicious';
  summary: string;
  recommendedAction: string;
  status: 'open' | 'blocked' | 'dismissed';
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface AuditLog {
  id: string;
  ownerId: string;
  action: string;
  category: AuditCategory;
  severity: 'info' | 'warning' | 'critical';
  actorEmail: string;
  target: string;
  details: string;
  createdAt?: unknown;
}

export interface ThreatAnalysisResponse {
  title: string;
  severity: ThreatSeverity;
  verdict: 'benign' | 'suspicious' | 'malicious';
  attackVector: string;
  summary: string;
  recommendedAction: string;
  autoBlockRecommended: boolean;
}

export interface ComplianceAuditResponse {
  overallSummary: string;
  frameworks: {
    soc2: string;
    gdpr: string;
    hipaa: string;
    ccpa: string;
  };
  topRisks: string[];
  remediationPlan: string[];
}

export interface VulnFinding {
  id: string;
  title: string;
  severity: ThreatSeverity;
  detail: string;
  remediationTarget: NavSection;
  remediationLabel: string;
}
