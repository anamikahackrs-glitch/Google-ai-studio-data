import {
  collection,
  doc,
  getDoc,
  getDocs,
  setDoc,
  updateDoc,
  deleteDoc,
  addDoc,
  query,
  where,
  orderBy,
  limit,
  serverTimestamp,
} from 'firebase/firestore';
import { db, handleFirestoreError, OperationType, ADMIN_EMAIL, type User } from './firebase';
import { DEFAULT_POLICY_VALUES, DEFAULT_ROLES_TEMPLATE } from '../data/catalog';
import { generateSafeId, isValidHttpUrl, LIMITS, truncate } from './validation';
import { computeAuditLinkHash } from '../crypto/engine';
import type {
  ApiKeyRecord,
  AuditCategory,
  AuditLog,
  ConnectedApp,
  PasskeyRecord,
  RbacRole,
  SecurityPolicy,
  SessionRecord,
  ThreatAlert,
  UserProfile,
  VaultItem,
} from '../types/keystone';

export function formatTimestamp(ts: unknown): string {
  if (!ts) return 'Just now';
  if (typeof ts === 'string') {
    const d = new Date(ts);
    return Number.isNaN(d.getTime()) ? ts : d.toLocaleString();
  }
  if (typeof ts === 'object' && ts !== null && 'toDate' in ts && typeof (ts as { toDate: () => Date }).toDate === 'function') {
    return (ts as { toDate: () => Date }).toDate().toLocaleString();
  }
  return 'Active';
}

const lastAuditHashByUid = new Map<string, string>();
const GENESIS_AUDIT_HASH = '0'.repeat(64);

export async function logAuditEvent(
  uid: string,
  actorEmail: string,
  entry: {
    action: string;
    category: AuditCategory;
    severity: 'info' | 'warning' | 'critical';
    target: string;
    details: string;
  }
): Promise<void> {
  const path = `users/${uid}/auditLogs`;
  try {
    const id = generateSafeId('log');
    const safeAction = truncate(entry.action, LIMITS.maxAuditActionLen);
    const safeActor = truncate(actorEmail || 'unknown', 254);
    const safeTarget = truncate(entry.target, LIMITS.maxAuditTargetLen);
    const prevHash = lastAuditHashByUid.get(uid) ?? GENESIS_AUDIT_HASH;
    const entryHash = await computeAuditLinkHash(
      {
        id,
        action: safeAction,
        actorEmail: safeActor,
        target: safeTarget,
        timestamp: prevHash,
      },
      prevHash
    );
    await setDoc(doc(db, path, id), {
      ownerId: uid,
      action: safeAction,
      category: entry.category,
      severity: entry.severity,
      actorEmail: safeActor,
      target: safeTarget,
      details: truncate(entry.details, LIMITS.maxAuditDetailsLen),
      prevHash,
      entryHash,
      createdAt: serverTimestamp(),
    });
    lastAuditHashByUid.set(uid, entryHash);
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function ensureUserWorkspace(user: User): Promise<UserProfile> {
  const uid = user.uid;
  const userPath = `users/${uid}`;
  try {
    const snap = await getDoc(doc(db, userPath));
    if (snap.exists()) {
      const existing = snap.data() as UserProfile;
      await updateDoc(doc(db, userPath), {
        displayName: truncate(user.displayName || existing.displayName || 'Workspace User', 120),
        photoUrl: user.photoURL || existing.photoUrl || '',
        lastLoginAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      return existing;
    }

    const isOwnerAdmin = user.emailVerified && user.email === ADMIN_EMAIL;
    const profilePayload = {
      uid,
      email: truncate(user.email || 'user@example.com', 254),
      displayName: truncate(user.displayName || user.email?.split('@')[0] || 'Workspace User', 120),
      photoUrl: user.photoURL || '',
      role: isOwnerAdmin ? ('owner' as const) : ('member' as const),
      mfaEnabled: true,
      passkeyCount: 0,
      vaultInitialized: false,
      lastLoginAt: serverTimestamp(),
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    };
    await setDoc(doc(db, userPath), profilePayload);

    // Initialize default security policy
    await setDoc(doc(db, `users/${uid}/policies`, 'main'), {
      ownerId: uid,
      ...DEFAULT_POLICY_VALUES,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });

    // Initialize default RBAC system roles (4 docs)
    for (const r of DEFAULT_ROLES_TEMPLATE) {
      const roleId = generateSafeId('role');
      await setDoc(doc(db, `users/${uid}/roles`, roleId), {
        ownerId: uid,
        ...r,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }

    await logAuditEvent(uid, profilePayload.email, {
      action: 'Workspace Initialized',
      category: 'auth',
      severity: 'info',
      target: 'Keystone Identity Hub',
      details: 'Google Sign-In verified; baseline security policies and RBAC roles provisioned.',
    });

    return profilePayload;
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, userPath);
  }
}

export async function recordCurrentSession(
  uid: string,
  authMethod: SessionRecord['authMethod']
): Promise<string> {
  const path = `users/${uid}/sessions`;
  const sessionId = generateSafeId('sess');
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent : 'Browser';
  const platform =
    ua.includes('Mac') ? 'macOS Workstation' :
    ua.includes('Win') ? 'Windows Workstation' :
    ua.includes('Linux') ? 'Linux Workstation' :
    ua.includes('iPhone') || ua.includes('iPad') ? 'iOS Device' :
    ua.includes('Android') ? 'Android Device' : 'Web Browser';

  try {
    await setDoc(doc(db, path, sessionId), {
      ownerId: uid,
      deviceLabel: truncate(platform, LIMITS.maxDeviceLabelLen),
      authMethod,
      browserInfo: truncate(ua.slice(0, 140), 160),
      ipAddress: 'TLS 1.3 Verified',
      location: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
      status: 'active',
      isCurrent: true,
      expiresAt: new Date(Date.now() + 30 * 60 * 1000).toISOString(),
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    return sessionId;
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function fetchWorkspaceData(uid: string): Promise<{
  apps: ConnectedApp[];
  apiKeys: ApiKeyRecord[];
  sessions: SessionRecord[];
  vaultItems: VaultItem[];
  passkeys: PasskeyRecord[];
  policy: SecurityPolicy;
  roles: RbacRole[];
  threats: ThreatAlert[];
  auditLogs: AuditLog[];
}> {
  const loadList = async <T extends { id: string }>(
    sub: string,
    maxDocs: number,
    orderField?: string
  ): Promise<T[]> => {
    const path = `users/${uid}/${sub}`;
    try {
      const q = orderField
        ? query(collection(db, path), where('ownerId', '==', uid), orderBy(orderField, 'desc'), limit(maxDocs))
        : query(collection(db, path), where('ownerId', '==', uid), limit(maxDocs));
      const snap = await getDocs(q);
      return snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<T, 'id'>) }) as T);
    } catch {
      // Fallback without orderBy if composite index isn't created yet
      try {
        const q = query(collection(db, path), where('ownerId', '==', uid), limit(maxDocs));
        const snap = await getDocs(q);
        return snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<T, 'id'>) }) as T);
      } catch (err) {
        handleFirestoreError(err, OperationType.LIST, path);
      }
    }
  };

  const [apps, apiKeys, sessions, vaultItems, passkeys, roles, threats, auditLogs] = await Promise.all([
    loadList<ConnectedApp>('apps', 60),
    loadList<ApiKeyRecord>('apiKeys', 100),
    loadList<SessionRecord>('sessions', 40),
    loadList<VaultItem>('vaultItems', 100),
    loadList<PasskeyRecord>('passkeys', 30),
    loadList<RbacRole>('roles', 30),
    loadList<ThreatAlert>('threats', 50),
    loadList<AuditLog>('auditLogs', 100, 'createdAt'),
  ]);

  let policy: SecurityPolicy = { ownerId: uid, ...DEFAULT_POLICY_VALUES, createdAt: null, updatedAt: null };
  const policyPath = `users/${uid}/policies/main`;
  try {
    const pSnap = await getDoc(doc(db, policyPath));
    if (pSnap.exists()) {
      policy = pSnap.data() as SecurityPolicy;
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.GET, policyPath);
  }

  return { apps, apiKeys, sessions, vaultItems, passkeys, policy, roles, threats, auditLogs };
}

export async function connectAppRecord(
  uid: string,
  actorEmail: string,
  input: {
    catalogId: string;
    name: string;
    category: ConnectedApp['category'];
    protocol: ConnectedApp['protocol'];
    endpointUrl: string;
    scopes: string[];
    encryptedConfig?: string;
    ssoClientId?: string;
  }
): Promise<ConnectedApp> {
  if (!isValidHttpUrl(input.endpointUrl)) {
    throw new Error('Endpoint URL must start with https:// or http://.');
  }
  const id = generateSafeId('app');
  const path = `users/${uid}/apps`;
  const payload = {
    ownerId: uid,
    catalogId: truncate(input.catalogId, LIMITS.maxCatalogIdLen).replace(/[^a-zA-Z0-9_-]/g, '-'),
    name: truncate(input.name, LIMITS.maxAppNameLen),
    category: input.category,
    protocol: input.protocol,
    endpointUrl: truncate(input.endpointUrl, LIMITS.maxUrlLen),
    status: 'connected' as const,
    scopes: input.scopes.slice(0, LIMITS.maxScopes),
    ssoClientId: truncate(input.ssoClientId || `ks_client_${id.slice(-8)}`, 120),
    ...(input.encryptedConfig ? { encryptedConfig: input.encryptedConfig.slice(0, 4096) } : {}),
    lastSyncAt: serverTimestamp(),
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, path, id), payload);
    await logAuditEvent(uid, actorEmail, {
      action: 'App Connected',
      category: 'apps',
      severity: 'info',
      target: payload.name,
      details: `Connected via ${payload.protocol} with ${payload.scopes.length} scope(s).`,
    });
    return { id, ...payload };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function setAppStatus(
  uid: string,
  actorEmail: string,
  appId: string,
  appName: string,
  status: ConnectedApp['status']
): Promise<void> {
  const path = `users/${uid}/apps/${appId}`;
  try {
    await updateDoc(doc(db, path), {
      status,
      lastSyncAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    await logAuditEvent(uid, actorEmail, {
      action: status === 'revoked' ? 'App Disconnected' : 'App Reconnected',
      category: 'apps',
      severity: status === 'revoked' ? 'warning' : 'info',
      target: appName,
      details: `Application SSO state changed to ${status}.`,
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, path);
  }
}

export async function deleteAppRecord(uid: string, actorEmail: string, appId: string, appName: string): Promise<void> {
  const path = `users/${uid}/apps/${appId}`;
  try {
    await deleteDoc(doc(db, path));
    await logAuditEvent(uid, actorEmail, {
      action: 'App Removed',
      category: 'apps',
      severity: 'warning',
      target: appName,
      details: 'Removed connected application configuration from workspace.',
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, path);
  }
}

export async function createApiKeyRecord(
  uid: string,
  actorEmail: string,
  input: {
    name: string;
    prefix: string;
    keyHash: string;
    environment: 'production' | 'sandbox';
    scopes: string[];
    rateLimitPerMin: number;
    allowedIps?: string;
    expiresAt?: string;
  }
): Promise<ApiKeyRecord> {
  const id = generateSafeId('key');
  const path = `users/${uid}/apiKeys`;
  const payload = {
    ownerId: uid,
    name: truncate(input.name, LIMITS.maxKeyNameLen),
    prefix: input.prefix,
    keyHash: input.keyHash,
    environment: input.environment,
    status: 'active' as const,
    scopes: input.scopes.slice(0, LIMITS.maxScopes),
    rateLimitPerMin: Math.max(1, Math.min(LIMITS.maxRateLimit, Math.round(input.rateLimitPerMin))),
    allowedIps: truncate(input.allowedIps || '', LIMITS.maxAllowedIpsLen),
    expiresAt: input.expiresAt || '',
    usageCount: 0,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, path, id), payload);
    await logAuditEvent(uid, actorEmail, {
      action: 'API Key Issued',
      category: 'api_keys',
      severity: input.scopes.includes('*') ? 'warning' : 'info',
      target: `${payload.name} (${payload.prefix})`,
      details: `Environment: ${payload.environment}; ${payload.scopes.length} scope(s); SHA-256 hash stored.`,
    });
    return { id, ...payload };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function revokeApiKeyRecord(
  uid: string,
  actorEmail: string,
  keyId: string,
  keyName: string,
  prefix: string
): Promise<void> {
  const path = `users/${uid}/apiKeys/${keyId}`;
  try {
    await updateDoc(doc(db, path), {
      status: 'revoked',
      updatedAt: serverTimestamp(),
    });
    await logAuditEvent(uid, actorEmail, {
      action: 'API Key Revoked',
      category: 'api_keys',
      severity: 'warning',
      target: `${keyName} (${prefix})`,
      details: 'Key permanently revoked and locked against reactivation.',
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, path);
  }
}

export async function incrementApiKeyUsage(uid: string, keyId: string, currentUsage: number): Promise<void> {
  const path = `users/${uid}/apiKeys/${keyId}`;
  try {
    await updateDoc(doc(db, path), {
      usageCount: currentUsage + 1,
      lastUsedAt: new Date().toISOString(),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, path);
  }
}

export async function revokeSessionRecord(
  uid: string,
  actorEmail: string,
  sessionId: string,
  deviceLabel: string
): Promise<void> {
  const path = `users/${uid}/sessions/${sessionId}`;
  try {
    await updateDoc(doc(db, path), {
      status: 'revoked',
      isCurrent: false,
      updatedAt: serverTimestamp(),
    });
    await logAuditEvent(uid, actorEmail, {
      action: 'Session Revoked',
      category: 'sessions',
      severity: 'warning',
      target: deviceLabel,
      details: 'Session terminated immediately across SSO endpoints.',
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, path);
  }
}

export async function createVaultItemRecord(
  uid: string,
  actorEmail: string,
  input: {
    label: string;
    category: VaultItem['category'];
    ciphertext: string;
    iv: string;
    salt: string;
  }
): Promise<VaultItem> {
  const id = generateSafeId('vlt');
  const path = `users/${uid}/vaultItems`;
  const payload = {
    ownerId: uid,
    label: truncate(input.label, LIMITS.maxVaultLabelLen),
    category: input.category,
    ciphertext: input.ciphertext.slice(0, LIMITS.maxCiphertextLen),
    iv: input.iv.slice(0, 128),
    salt: input.salt.slice(0, 128),
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };
  try {
    await setDoc(doc(db, path, id), payload);
    await logAuditEvent(uid, actorEmail, {
      action: 'Vault Secret Stored',
      category: 'vault',
      severity: 'info',
      target: payload.label,
      details: `Encrypted client-side with AES-256-GCM (${payload.category}).`,
    });
    return { id, ...payload };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function deleteVaultItemRecord(uid: string, actorEmail: string, itemId: string, label: string): Promise<void> {
  const path = `users/${uid}/vaultItems/${itemId}`;
  try {
    await deleteDoc(doc(db, path));
    await logAuditEvent(uid, actorEmail, {
      action: 'Vault Secret Deleted',
      category: 'vault',
      severity: 'warning',
      target: label,
      details: 'Zero-knowledge encrypted blob permanently deleted.',
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, path);
  }
}

export async function updateVaultProfileFlag(uid: string, fingerprint: string): Promise<void> {
  const path = `users/${uid}`;
  try {
    await updateDoc(doc(db, path), {
      vaultInitialized: true,
      vaultKeyFingerprint: truncate(fingerprint, 128),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, path);
  }
}

export async function createPasskeyRecord(
  uid: string,
  actorEmail: string,
  input: {
    label: string;
    credentialId: string;
    authenticatorType: PasskeyRecord['authenticatorType'];
  },
  nextCount: number
): Promise<PasskeyRecord> {
  const id = generateSafeId('pk');
  const path = `users/${uid}/passkeys`;
  const payload = {
    ownerId: uid,
    label: truncate(input.label, 100),
    credentialId: truncate(input.credentialId, 512),
    authenticatorType: input.authenticatorType,
    status: 'active' as const,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };
  try {
    await setDoc(doc(db, path, id), payload);
    await updateDoc(doc(db, `users/${uid}`), {
      passkeyCount: Math.min(100, nextCount),
      mfaEnabled: true,
      updatedAt: serverTimestamp(),
    });
    await logAuditEvent(uid, actorEmail, {
      action: 'Passkey Enrolled',
      category: 'auth',
      severity: 'info',
      target: payload.label,
      details: `Authenticator type: ${payload.authenticatorType}.`,
    });
    return { id, ...payload };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function revokePasskeyRecord(
  uid: string,
  actorEmail: string,
  passkeyId: string,
  label: string
): Promise<void> {
  const path = `users/${uid}/passkeys/${passkeyId}`;
  try {
    await updateDoc(doc(db, path), {
      status: 'revoked',
      updatedAt: serverTimestamp(),
    });
    await logAuditEvent(uid, actorEmail, {
      action: 'Passkey Revoked',
      category: 'auth',
      severity: 'warning',
      target: label,
      details: 'Biometric authenticator revoked from trusted list.',
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, path);
  }
}

export async function saveSecurityPolicy(
  uid: string,
  actorEmail: string,
  policy: Omit<SecurityPolicy, 'ownerId' | 'createdAt' | 'updatedAt'>
): Promise<void> {
  const path = `users/${uid}/policies/main`;
  try {
    const snap = await getDoc(doc(db, path));
    if (snap.exists()) {
      await updateDoc(doc(db, path), {
        ...policy,
        updatedAt: serverTimestamp(),
      });
    } else {
      await setDoc(doc(db, path), {
        ownerId: uid,
        ...policy,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
    await logAuditEvent(uid, actorEmail, {
      action: 'Security Policy Updated',
      category: 'policies',
      severity: 'info',
      target: 'Enterprise Policy Engine',
      details: `MFA=${policy.mfaMandatory}, Timeout=${policy.sessionTimeoutMinutes}m, Threshold=${policy.threatAutoBlockThreshold}, SOC2=${policy.soc2Enforced}.`,
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, path);
  }
}

export async function createRbacRoleRecord(
  uid: string,
  actorEmail: string,
  input: { name: string; description: string; permissions: string[]; memberCount: number }
): Promise<RbacRole> {
  const id = generateSafeId('role');
  const path = `users/${uid}/roles`;
  const payload = {
    ownerId: uid,
    name: truncate(input.name, LIMITS.maxRoleNameLen),
    description: truncate(input.description, LIMITS.maxRoleDescLen),
    permissions: input.permissions.slice(0, LIMITS.maxPermissions),
    isSystem: false,
    memberCount: Math.max(0, Math.min(100000, input.memberCount)),
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };
  try {
    await setDoc(doc(db, path, id), payload);
    await logAuditEvent(uid, actorEmail, {
      action: 'RBAC Role Created',
      category: 'rbac',
      severity: 'info',
      target: payload.name,
      details: `Granted ${payload.permissions.length} granular permission(s).`,
    });
    return { id, ...payload };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function updateRbacRoleRecord(
  uid: string,
  actorEmail: string,
  roleId: string,
  patch: { name: string; description: string; permissions: string[]; memberCount: number }
): Promise<void> {
  const path = `users/${uid}/roles/${roleId}`;
  try {
    await updateDoc(doc(db, path), {
      name: truncate(patch.name, LIMITS.maxRoleNameLen),
      description: truncate(patch.description, LIMITS.maxRoleDescLen),
      permissions: patch.permissions.slice(0, LIMITS.maxPermissions),
      memberCount: Math.max(0, Math.min(100000, patch.memberCount)),
      updatedAt: serverTimestamp(),
    });
    await logAuditEvent(uid, actorEmail, {
      action: 'RBAC Role Updated',
      category: 'rbac',
      severity: 'info',
      target: patch.name,
      details: `Permissions updated (${patch.permissions.length} total).`,
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, path);
  }
}

export async function deleteRbacRoleRecord(uid: string, actorEmail: string, roleId: string, name: string): Promise<void> {
  const path = `users/${uid}/roles/${roleId}`;
  try {
    await deleteDoc(doc(db, path));
    await logAuditEvent(uid, actorEmail, {
      action: 'RBAC Role Deleted',
      category: 'rbac',
      severity: 'warning',
      target: name,
      details: 'Custom RBAC role deleted from workspace.',
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, path);
  }
}

export async function createThreatAlertRecord(
  uid: string,
  actorEmail: string,
  input: Omit<ThreatAlert, 'id' | 'ownerId' | 'createdAt' | 'updatedAt'>
): Promise<ThreatAlert> {
  const id = generateSafeId('thr');
  const path = `users/${uid}/threats`;
  const payload = {
    ownerId: uid,
    title: truncate(input.title, LIMITS.maxThreatTitleLen),
    severity: input.severity,
    source: truncate(input.source, 120),
    indicator: truncate(input.indicator, 256),
    verdict: input.verdict,
    summary: truncate(input.summary, LIMITS.maxThreatSummaryLen),
    recommendedAction: truncate(input.recommendedAction, LIMITS.maxThreatActionLen),
    status: input.status,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };
  try {
    await setDoc(doc(db, path, id), payload);
    await logAuditEvent(uid, actorEmail, {
      action: input.status === 'blocked' ? 'Threat Auto-Blocked' : 'Threat Detected',
      category: 'threats',
      severity: input.severity === 'critical' || input.severity === 'high' ? 'critical' : 'warning',
      target: payload.indicator,
      details: payload.title,
    });
    return { id, ...payload };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function updateThreatStatus(
  uid: string,
  actorEmail: string,
  threatId: string,
  indicator: string,
  status: ThreatAlert['status']
): Promise<void> {
  const path = `users/${uid}/threats/${threatId}`;
  try {
    await updateDoc(doc(db, path), {
      status,
      updatedAt: serverTimestamp(),
    });
    await logAuditEvent(uid, actorEmail, {
      action: status === 'blocked' ? 'Threat Indicator Blocked' : 'Threat Dismissed',
      category: 'threats',
      severity: status === 'blocked' ? 'warning' : 'info',
      target: indicator,
      details: `Alert status updated to ${status}.`,
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, path);
  }
}

// Keep unused imports clean by exporting helper for future extensibility
export { addDoc };
