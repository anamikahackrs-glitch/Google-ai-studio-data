/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useState } from 'react';
import {
  LayoutDashboard,
  Grid2x2,
  KeyRound,
  Lock,
  ShieldAlert,
  Fingerprint,
  Sliders,
  FileCheck2,
  ScrollText,
  Menu,
  X,
  LogOut,
  Sun,
  Moon,
  Plus,
} from 'lucide-react';
import {
  auth,
  onAuthStateChanged,
  signInWithGoogle,
  signOutUser,
  testConnection,
  type User,
} from './lib/firebase';
import {
  connectAppRecord,
  createApiKeyRecord,
  createPasskeyRecord,
  createRbacRoleRecord,
  createThreatAlertRecord,
  createVaultItemRecord,
  deleteAppRecord,
  deleteRbacRoleRecord,
  deleteVaultItemRecord,
  ensureUserWorkspace,
  fetchWorkspaceData,
  incrementApiKeyUsage,
  logAuditEvent,
  recordCurrentSession,
  revokeApiKeyRecord,
  revokePasskeyRecord,
  revokeSessionRecord,
  saveSecurityPolicy,
  setAppStatus,
  updateRbacRoleRecord,
  updateThreatStatus,
  updateVaultProfileFlag,
} from './lib/firestoreStore';
import { DEFAULT_POLICY_VALUES } from './data/catalog';
import { saveMetadataSnapshot } from './lib/offlineCache';
import { authFetch } from './lib/apiClient';
import { syncQueuedOfflineAuditEvents } from './dashboard/indexedDbStore';
import { ErrorBoundary } from './components/ErrorBoundary';
import { SignedOutGate } from './components/SignedOutGate';
import { OverviewView } from './components/OverviewView';
import { AppsView } from './components/AppsView';
import { KeysAndSdkView } from './components/KeysAndSdkView';
import { VaultView } from './components/VaultView';
import { ThreatsView } from './components/ThreatsView';
import { SessionsView } from './components/SessionsView';
import { PoliciesRbacView } from './components/PoliciesRbacView';
import { ComplianceAuditView } from './components/ComplianceAuditView';
import type {
  ApiKeyRecord,
  AppCategory,
  AuditLog,
  CatalogApp,
  ConnectedApp,
  NavSection,
  PasskeyRecord,
  RbacRole,
  SecurityPolicy,
  SessionRecord,
  SsoProtocol,
  ThreatAlert,
  UserProfile,
  VaultItem,
} from './types/keystone';

const NAV_ITEMS: { id: NavSection; label: string; icon: typeof LayoutDashboard }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'apps', label: 'Apps', icon: Grid2x2 },
  { id: 'keys', label: 'API Keys & SDK', icon: KeyRound },
  { id: 'vault', label: 'Zero-Knowledge', icon: Lock },
  { id: 'threats', label: 'AI Threats', icon: ShieldAlert },
  { id: 'sessions', label: 'Passkeys', icon: Fingerprint },
  { id: 'policies', label: 'Policies & RBAC', icon: Sliders },
  { id: 'compliance', label: 'Compliance', icon: FileCheck2 },
  { id: 'audit', label: 'Audit Logs', icon: ScrollText },
];

export default function App() {
  return (
    <ErrorBoundary>
      <KeystoneApp />
    </ErrorBoundary>
  );
}

function KeystoneApp() {
  const [authReady, setAuthReady] = useState(false);
  const [user, setUser] = useState<User | null>(null);
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [isSigningIn, setIsSigningIn] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [section, setSection] = useState<NavSection>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [darkMode, setDarkMode] = useState(() =>
    typeof window !== 'undefined' ? localStorage.getItem('keystone_theme') === 'dark' : false
  );
  const [isOnline, setIsOnline] = useState(() =>
    typeof navigator !== 'undefined' ? navigator.onLine : true
  );

  // Workspace data
  const [loadingData, setLoadingData] = useState(false);
  const [apps, setApps] = useState<ConnectedApp[]>([]);
  const [apiKeys, setApiKeys] = useState<ApiKeyRecord[]>([]);
  const [sessions, setSessions] = useState<SessionRecord[]>([]);
  const [vaultItems, setVaultItems] = useState<VaultItem[]>([]);
  const [passkeys, setPasskeys] = useState<PasskeyRecord[]>([]);
  const [policy, setPolicy] = useState<SecurityPolicy>({
    ownerId: '',
    ...DEFAULT_POLICY_VALUES,
    createdAt: null,
    updatedAt: null,
  });
  const [roles, setRoles] = useState<RbacRole[]>([]);
  const [threats, setThreats] = useState<ThreatAlert[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);

  // In-memory Zero-Knowledge Vault state (never stored in browser storage)
  const [vaultPassphrase, setVaultPassphrase] = useState<string | null>(null);
  const [vaultFingerprint, setVaultFingerprint] = useState<string | null>(null);

  // Global modals
  const [customAppModal, setCustomAppModal] = useState(false);
  const [launchApp, setLaunchApp] = useState<ConnectedApp | null>(null);
  const [issueKeyModal, setIssueKeyModal] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => {
      setToast((curr) => (curr === msg ? null : curr));
    }, 3200);
  }, []);

  // Theme sync
  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    localStorage.setItem('keystone_theme', darkMode ? 'dark' : 'light');
  }, [darkMode]);

  // Network online/offline listeners + automatic offline audit queue sync
  useEffect(() => {
    const onOnline = async () => {
      setIsOnline(true);
      const activeUser = auth.currentUser;
      if (activeUser) {
        const res = await syncQueuedOfflineAuditEvents((entry) =>
          logAuditEvent(activeUser.uid, activeUser.email || 'user', {
            action: entry.action,
            category: 'vault',
            severity: 'info',
            target: entry.target,
            details: `Synced queued offline event from ${entry.timestamp}.`,
          })
        );
        if (res.synced > 0) {
          showToast(`Back online — synced ${res.synced} queued offline audit event(s).`);
          return;
        }
      }
      showToast('Back online — cloud sync restored.');
    };
    const onOffline = () => {
      setIsOnline(false);
      showToast('Offline mode — showing cached encrypted metadata.');
    };
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);
    return () => {
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
    };
  }, [showToast]);

  // Startup connection check
  useEffect(() => {
    void testConnection();
  }, []);

  const refreshWorkspace = useCallback(async (uid: string) => {
    setLoadingData(true);
    try {
      const data = await fetchWorkspaceData(uid);
      setApps(data.apps);
      setApiKeys(data.apiKeys);
      setSessions(data.sessions);
      setVaultItems(data.vaultItems);
      setPasskeys(data.passkeys);
      setPolicy(data.policy);
      setRoles(data.roles);
      setThreats(data.threats);
      setAuditLogs(data.auditLogs);
      saveMetadataSnapshot(uid, {
        appCount: data.apps.length,
        keyCount: data.apiKeys.length,
        sessionCount: data.sessions.length,
        updatedAt: new Date().toISOString(),
      });
    } finally {
      setLoadingData(false);
    }
  }, []);

  // Firebase Auth listener
  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (signedInUser) => {
      setUser(signedInUser);
      setAuthReady(true);
      if (signedInUser) {
        try {
          authFetch('/api/auth/session', { method: 'POST' }).catch(() => undefined);
          const prof = await ensureUserWorkspace(signedInUser);
          setProfile(prof);
          setVaultFingerprint(prof.vaultKeyFingerprint || null);
          const sessionKey = `ks_sess_${signedInUser.uid}`;
          if (!sessionStorage.getItem(sessionKey)) {
            await recordCurrentSession(signedInUser.uid, 'google_oauth');
            sessionStorage.setItem(sessionKey, '1');
          }
          const synced = await syncQueuedOfflineAuditEvents((entry) =>
            logAuditEvent(signedInUser.uid, signedInUser.email || 'user', {
              action: entry.action,
              category: 'vault',
              severity: 'info',
              target: entry.target,
              details: `Synced queued offline event from ${entry.timestamp}.`,
            })
          );
          if (synced.synced > 0) {
            showToast(`Synced ${synced.synced} queued offline audit event(s).`);
          }
          await refreshWorkspace(signedInUser.uid);
        } catch (err) {
          setAuthError(err instanceof Error ? err.message : 'Failed to load workspace.');
        }
      } else {
        fetch('/api/auth/session', { method: 'DELETE' }).catch(() => undefined);
        setProfile(null);
        setVaultPassphrase(null);
        setApps([]);
        setApiKeys([]);
        setSessions([]);
        setVaultItems([]);
        setPasskeys([]);
        setRoles([]);
        setThreats([]);
        setAuditLogs([]);
      }
    });
    return unsubscribe;
  }, [refreshWorkspace]);

  // Idle auto-lock timer for Zero-Knowledge Vault
  useEffect(() => {
    if (!vaultPassphrase) return;
    const ms = Math.max(5, policy.sessionTimeoutMinutes) * 60_000;
    const timer = window.setTimeout(() => {
      setVaultPassphrase(null);
      showToast('Zero-knowledge vault auto-locked after idle timeout.');
    }, ms);
    return () => window.clearTimeout(timer);
  }, [vaultPassphrase, policy.sessionTimeoutMinutes, showToast]);

  const handleSignIn = async () => {
    setIsSigningIn(true);
    setAuthError(null);
    try {
      await signInWithGoogle();
    } catch {
      setAuthError('Sign-in was cancelled or blocked. Allow pop-ups and try again.');
    } finally {
      setIsSigningIn(false);
    }
  };

  const handleSignOut = async () => {
    setVaultPassphrase(null);
    await signOutUser();
  };

  if (!authReady) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-slate-950">
        <div className="text-sm text-slate-500 dark:text-slate-400">Loading Keystone workspace...</div>
      </div>
    );
  }

  if (!user) {
    return <SignedOutGate onSignIn={handleSignIn} isSigningIn={isSigningIn} error={authError} />;
  }

  const uid = user.uid;
  const email = user.email || 'user@example.com';
  const currentNavLabel = NAV_ITEMS.find((n) => n.id === section)?.label || 'Overview';

  const handleConnectCatalogApp = async (item: CatalogApp) => {
    await connectAppRecord(uid, email, {
      catalogId: item.id,
      name: item.name,
      category: item.category,
      protocol: item.protocol,
      endpointUrl: item.endpointUrl,
      scopes: item.defaultScopes,
    });
    await refreshWorkspace(uid);
    showToast(`${item.name} connected via ${item.protocol}.`);
  };

  const handleConnectCustomApp = async (input: {
    name: string;
    category: AppCategory;
    protocol: SsoProtocol;
    endpointUrl: string;
    scopes: string[];
  }) => {
    await connectAppRecord(uid, email, {
      catalogId: input.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 48) || 'custom-app',
      ...input,
    });
    await refreshWorkspace(uid);
    showToast(`${input.name} connected.`);
  };

  const handleToggleAppStatus = async (app: ConnectedApp, next: ConnectedApp['status']) => {
    await setAppStatus(uid, email, app.id, app.name, next);
    await refreshWorkspace(uid);
    showToast(next === 'revoked' ? `${app.name} revoked.` : `${app.name} reconnected.`);
  };

  const handleDeleteApp = async (app: ConnectedApp) => {
    await deleteAppRecord(uid, email, app.id, app.name);
    await refreshWorkspace(uid);
    showToast(`${app.name} removed.`);
  };

  const handleCreateKey = async (input: {
    name: string;
    prefix: string;
    keyHash: string;
    environment: 'production' | 'sandbox';
    scopes: string[];
    rateLimitPerMin: number;
    allowedIps?: string;
    expiresAt?: string;
  }) => {
    const created = await createApiKeyRecord(uid, email, input);
    await refreshWorkspace(uid);
    showToast(`Issued key ${created.prefix}.`);
    return created;
  };

  const handleRevokeKey = async (key: ApiKeyRecord) => {
    await revokeApiKeyRecord(uid, email, key.id, key.name, key.prefix);
    await refreshWorkspace(uid);
    showToast(`Key ${key.prefix} revoked.`);
  };

  const handleMarkKeyVerified = async (key: ApiKeyRecord) => {
    await incrementApiKeyUsage(uid, key.id, key.usageCount);
    await refreshWorkspace(uid);
  };

  const contextSummary = `Apps=${apps.filter((a) => a.status === 'connected').length}, ActiveKeys=${apiKeys.filter((k) => k.status === 'active').length}, ActiveSessions=${sessions.filter((s) => s.status === 'active').length}, Passkeys=${passkeys.filter((p) => p.status === 'active').length}, MFA=${policy.mfaMandatory}, SOC2=${policy.soc2Enforced}, GDPR=${policy.gdprEnforced}, HIPAA=${policy.hipaaEnforced}.`;

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-[248px] shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 sticky top-0 h-screen">
        <div className="h-16 px-6 flex items-center border-b border-slate-200/80 dark:border-slate-800/80">
          <span className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-white">
            Keystone
          </span>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
            const active = section === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setSection(id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-blue-50 text-blue-800 dark:bg-blue-950/60 dark:text-blue-300'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200/80 dark:border-slate-800/80 space-y-3">
          <div className="flex items-center gap-2.5">
            <img
              src={user.photoURL || '/src/assets/images/keystone_avatar_admin_1798267650616.jpg'}
              alt={user.displayName || 'Account avatar'}
              referrerPolicy="no-referrer"
              className="h-8 w-8 rounded-full object-cover border border-slate-200 dark:border-slate-700 shrink-0"
            />
            <div className="min-w-0 flex-1">
              <p className="text-xs font-semibold text-slate-900 dark:text-white truncate">
                {user.displayName || email.split('@')[0]}
              </p>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {profile?.role || 'member'} · {isOnline ? 'Synced' : 'Offline'}
              </p>
            </div>
          </div>

          <div className="flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={() => setDarkMode((d) => !d)}
              className="flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
            >
              {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
              {darkMode ? 'Light' : 'Dark'}
            </button>
            <button
              type="button"
              onClick={handleSignOut}
              aria-label="Sign out"
              className="inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:text-red-700 hover:border-red-200 dark:hover:text-red-400 cursor-pointer"
            >
              <LogOut className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-slate-950/50" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative w-64 max-w-[80vw] bg-white dark:bg-slate-900 h-full flex flex-col border-r border-slate-200 dark:border-slate-800">
            <div className="h-14 px-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
              <span className="font-display text-base font-bold text-slate-900 dark:text-white">
                Keystone
              </span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-1 text-slate-500"
                aria-label="Close navigation"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <nav className="flex-1 overflow-y-auto p-3 space-y-1">
              {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => {
                    setSection(id);
                    setMobileMenuOpen(false);
                  }}
                  className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm font-medium ${
                    section === id
                      ? 'bg-blue-50 text-blue-800 dark:bg-blue-950/60 dark:text-blue-300'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  <Icon className="h-4 w-4" />
                  <span>{label}</span>
                </button>
              ))}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb on left + at most 2 concise action buttons on right */}
        <header className="h-16 px-4 sm:px-6 lg:px-8 border-b border-slate-200/80 dark:border-slate-800/80 bg-white/95 dark:bg-slate-900/95 backdrop-blur flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              aria-label="Open menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="text-sm text-slate-500 dark:text-slate-400 truncate whitespace-nowrap">
              <span>Keystone</span>
              <span className="mx-2">/</span>
              <span className="font-medium text-slate-900 dark:text-white">{currentNavLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => {
                setSection('keys');
                setIssueKeyModal(true);
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Plus className="h-3.5 w-3.5" />
              Issue key
            </button>
            {vaultPassphrase && (
              <button
                type="button"
                onClick={() => {
                  setVaultPassphrase(null);
                  showToast('Vault locked.');
                }}
                className="hidden sm:inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
              >
                <Lock className="h-3.5 w-3.5" />
                Lock vault
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 w-full max-w-[1280px] mx-auto px-4 sm:px-6 lg:px-8 py-8">
          {loadingData && apps.length === 0 && auditLogs.length === 0 ? (
            <div className="space-y-4">
              <div className="h-8 w-56 rounded-lg bg-slate-200/70 dark:bg-slate-800 animate-pulse" />
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                {[1, 2, 3, 4].map((i) => (
                  <div key={i} className="h-28 rounded-xl bg-slate-200/70 dark:bg-slate-800 animate-pulse" />
                ))}
              </div>
              <div className="h-64 rounded-xl bg-slate-200/70 dark:bg-slate-800 animate-pulse" />
            </div>
          ) : section === 'overview' ? (
            <OverviewView
              apps={apps}
              apiKeys={apiKeys}
              sessions={sessions}
              threats={threats}
              auditLogs={auditLogs}
              policy={policy}
              passkeyCount={passkeys.filter((p) => p.status === 'active').length}
              vaultItemCount={vaultItems.length}
              onNavigate={setSection}
              onOpenConnectModal={() => {
                setSection('apps');
                setCustomAppModal(true);
              }}
              onLaunchApp={(app) => {
                setLaunchApp(app);
                setSection('apps');
              }}
              onRevokeApp={(app) => handleToggleAppStatus(app, 'revoked')}
            />
          ) : section === 'apps' ? (
            <AppsView
              connectedApps={apps}
              userEmail={email}
              userUid={uid}
              onConnectCatalogApp={handleConnectCatalogApp}
              onConnectCustomApp={handleConnectCustomApp}
              onToggleAppStatus={handleToggleAppStatus}
              onDeleteApp={handleDeleteApp}
              customModalOpen={customAppModal}
              onCloseCustomModal={() => setCustomAppModal(false)}
              onOpenCustomModal={() => setCustomAppModal(true)}
              launchApp={launchApp}
              onSetLaunchApp={setLaunchApp}
            />
          ) : section === 'keys' ? (
            <KeysAndSdkView
              apiKeys={apiKeys}
              connectedApps={apps}
              onCreateKey={handleCreateKey}
              onRevokeKey={handleRevokeKey}
              onMarkKeyVerified={handleMarkKeyVerified}
              issueModalOpen={issueKeyModal}
              onOpenIssueModal={() => setIssueKeyModal(true)}
              onCloseIssueModal={() => setIssueKeyModal(false)}
            />
          ) : section === 'vault' ? (
            <VaultView
              uid={uid}
              vaultItems={vaultItems}
              vaultPassphrase={vaultPassphrase}
              vaultFingerprint={vaultFingerprint}
              isOnline={isOnline}
              onUnlockVault={async (passphrase, fp) => {
                setVaultPassphrase(passphrase);
                setVaultFingerprint(fp);
                await updateVaultProfileFlag(uid, fp);
                await logAuditEvent(uid, email, {
                  action: 'Vault Unlocked',
                  category: 'vault',
                  severity: 'info',
                  target: 'Zero-Knowledge Vault',
                  details: `Derived AES-256-GCM key in memory (fp: ${fp.slice(0, 14)}…).`,
                });
                await refreshWorkspace(uid);
                showToast('Zero-knowledge vault unlocked in memory.');
              }}
              onLockVault={() => {
                setVaultPassphrase(null);
                showToast('Vault locked and key cleared from memory.');
              }}
              onAddVaultItem={async (input) => {
                await createVaultItemRecord(uid, email, input);
                await refreshWorkspace(uid);
                showToast('Encrypted secret synced to Firestore.');
              }}
              onDeleteVaultItem={async (item) => {
                await deleteVaultItemRecord(uid, email, item.id, item.label);
                await refreshWorkspace(uid);
                showToast(`Deleted "${item.label}".`);
              }}
              onRefreshSync={() => refreshWorkspace(uid)}
            />
          ) : section === 'threats' ? (
            <ThreatsView
              threats={threats}
              policy={policy}
              contextSummary={contextSummary}
              onCreateThreat={async (alert) => {
                await createThreatAlertRecord(uid, email, alert);
                await refreshWorkspace(uid);
                showToast(
                  alert.status === 'blocked'
                    ? 'Threat analyzed and auto-blocked per policy.'
                    : 'Threat finding logged for review.'
                );
              }}
              onUpdateThreatStatus={async (threat, status) => {
                await updateThreatStatus(uid, email, threat.id, threat.indicator, status);
                await refreshWorkspace(uid);
                showToast(`Alert marked ${status}.`);
              }}
            />
          ) : section === 'sessions' ? (
            <SessionsView
              uid={uid}
              userEmail={email}
              userDisplayName={user.displayName || email}
              sessions={sessions}
              passkeys={passkeys}
              sessionTimeoutMinutes={policy.sessionTimeoutMinutes}
              onEnrollPasskey={async (input) => {
                await createPasskeyRecord(uid, email, input, passkeys.filter((p) => p.status === 'active').length + 1);
                await refreshWorkspace(uid);
                showToast(`Passkey "${input.label}" enrolled.`);
              }}
              onRevokePasskey={async (pk) => {
                await revokePasskeyRecord(uid, email, pk.id, pk.label);
                await refreshWorkspace(uid);
                showToast(`Passkey "${pk.label}" revoked.`);
              }}
              onRevokeSession={async (s) => {
                await revokeSessionRecord(uid, email, s.id, s.deviceLabel);
                await refreshWorkspace(uid);
                showToast(`Session "${s.deviceLabel}" revoked.`);
              }}
              onRevokeAllOtherSessions={async () => {
                const others = sessions.filter((s) => s.status === 'active' && !s.isCurrent);
                for (const s of others) {
                  await revokeSessionRecord(uid, email, s.id, s.deviceLabel);
                }
                await refreshWorkspace(uid);
                showToast(`Revoked ${others.length} other session(s).`);
              }}
            />
          ) : section === 'policies' ? (
            <PoliciesRbacView
              policy={policy}
              roles={roles}
              onSavePolicy={async (next) => {
                await saveSecurityPolicy(uid, email, next);
                await refreshWorkspace(uid);
                showToast('Enterprise security policies saved.');
              }}
              onCreateRole={async (input) => {
                await createRbacRoleRecord(uid, email, input);
                await refreshWorkspace(uid);
                showToast(`Role "${input.name}" created.`);
              }}
              onUpdateRole={async (roleId, input) => {
                await updateRbacRoleRecord(uid, email, roleId, input);
                await refreshWorkspace(uid);
                showToast(`Role "${input.name}" updated.`);
              }}
              onDeleteRole={async (role) => {
                await deleteRbacRoleRecord(uid, email, role.id, role.name);
                await refreshWorkspace(uid);
                showToast(`Role "${role.name}" deleted.`);
              }}
            />
          ) : (
            <ComplianceAuditView
              mode={section === 'audit' ? 'audit' : 'compliance'}
              apps={apps}
              apiKeys={apiKeys}
              sessions={sessions}
              threats={threats}
              auditLogs={auditLogs}
              policy={policy}
              passkeyCount={passkeys.filter((p) => p.status === 'active').length}
              vaultItemCount={vaultItems.length}
              onNavigate={setSection}
              onExportLogged={async (reportType) => {
                await logAuditEvent(uid, email, {
                  action: 'Report Exported',
                  category: 'compliance',
                  severity: 'info',
                  target: reportType,
                  details: `Exported ${auditLogs.length} audit record(s) for compliance review.`,
                });
                await refreshWorkspace(uid);
                showToast(`${reportType} downloaded.`);
              }}
            />
          )}
        </main>
      </div>

      {/* Transient Notification Toast */}
      {toast && (
        <div
          role="status"
          className="fixed bottom-5 right-5 z-50 px-4 py-2.5 rounded-lg bg-slate-900 dark:bg-white text-white dark:text-slate-900 text-xs font-medium shadow-lg"
        >
          {toast}
        </div>
      )}
    </div>
  );
}
