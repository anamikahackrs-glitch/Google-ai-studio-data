import { useMemo, useState } from 'react';
import {
  Plus,
  Copy,
  Check,
  RotateCw,
  Ban,
  Download,
  Terminal,
  Search,
  KeyRound,
  ShieldCheck,
  X,
} from 'lucide-react';
import { API_KEY_SCOPES } from '../data/catalog';
import { generateApiKey } from '../lib/crypto';
import { verifyApiKeyAgainstHash } from '../crypto/engine';
import {
  SDK_PLATFORMS,
  buildSdkSnippet,
  buildDownloadableSdkFile,
  type SdkPlatform,
} from '../lib/sdkSnippets';
import { formatTimestamp } from '../lib/firestoreStore';
import { auth } from '../lib/firebase';
import { authFetch } from '../lib/apiClient';
import { UniversalConnectButton } from '../sdk/UniversalConnectButton';
import type { ApiKeyRecord, ConnectedApp } from '../types/keystone';

interface KeysAndSdkViewProps {
  apiKeys: ApiKeyRecord[];
  connectedApps: ConnectedApp[];
  onCreateKey: (input: {
    name: string;
    prefix: string;
    keyHash: string;
    environment: 'production' | 'sandbox';
    scopes: string[];
    rateLimitPerMin: number;
    allowedIps?: string;
    expiresAt?: string;
  }) => Promise<ApiKeyRecord>;
  onRevokeKey: (key: ApiKeyRecord) => Promise<void>;
  onMarkKeyVerified: (key: ApiKeyRecord) => Promise<void>;
  issueModalOpen: boolean;
  onOpenIssueModal: () => void;
  onCloseIssueModal: () => void;
}

export function KeysAndSdkView({
  apiKeys,
  connectedApps,
  onCreateKey,
  onRevokeKey,
  onMarkKeyVerified,
  issueModalOpen,
  onOpenIssueModal,
  onCloseIssueModal,
}: KeysAndSdkViewProps) {
  const [tab, setTab] = useState<'keys' | 'sdk'>('keys');
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'revoked'>('all');

  // Issue modal state
  const [keyName, setKeyName] = useState('');
  const [env, setEnv] = useState<'production' | 'sandbox'>('production');
  const [selectedScopes, setSelectedScopes] = useState<string[]>([
    'apps:read',
    'apps:connect',
    'sessions:manage',
  ]);
  const [expiryDays, setExpiryDays] = useState('90');
  const [rateLimit, setRateLimit] = useState('1000');
  const [allowedIps, setAllowedIps] = useState('');
  const [isIssuing, setIsIssuing] = useState(false);

  // One-time reveal
  const [revealedKey, setRevealedKey] = useState<{ name: string; rawKey: string; prefix: string } | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);

  // Local SHA-256 verification tester
  const [verifyInput, setVerifyInput] = useState('');
  const [verifyResult, setVerifyResult] = useState<{ ok: boolean; text: string } | null>(null);

  // Universal Connect SDK builder state
  const [platform, setPlatform] = useState<SdkPlatform>('web');
  const [sdkKeyId, setSdkKeyId] = useState<string>('');
  const [sdkAppId, setSdkAppId] = useState<string>('');
  const [callbackUrl, setCallbackUrl] = useState('https://app.example.com/auth/callback');
  const [copiedSnippet, setCopiedSnippet] = useState(false);
  const [discoveryJson, setDiscoveryJson] = useState<string | null>(null);
  const [verifyApiOut, setVerifyApiOut] = useState<string | null>(null);
  const [testingSdk, setTestingSdk] = useState(false);

  const activeKeys = useMemo(() => apiKeys.filter((k) => k.status === 'active'), [apiKeys]);

  const filteredKeys = useMemo(() => {
    const q = search.trim().toLowerCase();
    return apiKeys.filter((k) => {
      if (statusFilter !== 'all' && k.status !== statusFilter) return false;
      if (!q) return true;
      return (
        k.name.toLowerCase().includes(q) ||
        k.prefix.toLowerCase().includes(q) ||
        k.environment.toLowerCase().includes(q)
      );
    });
  }, [apiKeys, search, statusFilter]);

  const toggleScope = (scopeId: string) => {
    setSelectedScopes((prev) =>
      prev.includes(scopeId) ? prev.filter((s) => s !== scopeId) : [...prev, scopeId]
    );
  };

  const handleIssue = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!keyName.trim()) return;
    setIsIssuing(true);
    try {
      const { rawKey, prefix, keyHash } = await generateApiKey(env);
      const expiresAt =
        expiryDays === 'never'
          ? ''
          : new Date(Date.now() + Number(expiryDays) * 86400_000).toISOString();

      await onCreateKey({
        name: keyName.trim(),
        prefix,
        keyHash,
        environment: env,
        scopes: selectedScopes.length ? selectedScopes : ['apps:read'],
        rateLimitPerMin: Math.max(1, Number(rateLimit) || 1000),
        allowedIps: allowedIps.trim(),
        expiresAt,
      });
      authFetch('/api/keys/register', {
        method: 'POST',
        body: JSON.stringify({
          keyHash,
          prefix,
          name: keyName.trim(),
          environment: env,
          scopes: selectedScopes.length ? selectedScopes : ['apps:read'],
          rateLimitPerMin: Math.max(1, Number(rateLimit) || 1000),
          expiresAt: expiresAt || undefined,
        }),
      }).catch(() => undefined);

      setRevealedKey({ name: keyName.trim(), rawKey, prefix });
      setKeyName('');
      setAllowedIps('');
      onCloseIssueModal();
    } finally {
      setIsIssuing(false);
    }
  };

  const handleRevoke = async (key: ApiKeyRecord) => {
    await onRevokeKey(key);
    authFetch('/api/keys/revoke', {
      method: 'POST',
      body: JSON.stringify({ keyHash: key.keyHash, prefix: key.prefix }),
    }).catch(() => undefined);
  };

  const handleRotate = async (oldKey: ApiKeyRecord) => {
    const { rawKey, prefix, keyHash } = await generateApiKey(oldKey.environment);
    await handleRevoke(oldKey);
    await onCreateKey({
      name: `${oldKey.name} (rotated)`,
      prefix,
      keyHash,
      environment: oldKey.environment,
      scopes: oldKey.scopes,
      rateLimitPerMin: oldKey.rateLimitPerMin,
      allowedIps: oldKey.allowedIps,
      expiresAt: oldKey.expiresAt,
    });
    authFetch('/api/keys/register', {
      method: 'POST',
      body: JSON.stringify({
        keyHash,
        prefix,
        name: `${oldKey.name} (rotated)`,
        environment: oldKey.environment,
        scopes: oldKey.scopes,
        rateLimitPerMin: oldKey.rateLimitPerMin,
        expiresAt: oldKey.expiresAt || undefined,
      }),
    }).catch(() => undefined);
    setRevealedKey({ name: `${oldKey.name} (rotated)`, rawKey, prefix });
  };

  const handleVerifyRawKey = async (e: React.FormEvent) => {
    e.preventDefault();
    const candidate = verifyInput.trim();
    if (!candidate) return;
    let match: ApiKeyRecord | null = null;
    for (const k of apiKeys) {
      if (await verifyApiKeyAgainstHash(candidate, k.keyHash)) {
        match = k;
      }
    }
    if (!match) {
      setVerifyResult({ ok: false, text: 'No matching SHA-256 hash found in this workspace.' });
      return;
    }
    if (match.status !== 'active') {
      setVerifyResult({
        ok: false,
        text: `Matched "${match.name}" (${match.prefix}), but key status is ${match.status}.`,
      });
      return;
    }
    await onMarkKeyVerified(match);
    setVerifyResult({
      ok: true,
      text: `Verified "${match.name}" (${match.prefix}) · Environment: ${match.environment} · Scopes: ${match.scopes.join(', ')}`,
    });
  };

  const selectedSdkKey =
    activeKeys.find((k) => k.id === sdkKeyId) || activeKeys[0] || null;
  const selectedSdkApp =
    connectedApps.find((a) => a.id === sdkAppId) || connectedApps[0] || null;

  const sdkCtx = {
    issuerUrl: typeof window !== 'undefined' ? window.location.origin : 'https://keystone.app',
    keyPrefix: selectedSdkKey?.prefix || 'sk_live_demo0000',
    scopes: selectedSdkKey?.scopes || ['openid', 'profile', 'email', 'apps:connect'],
    appName: selectedSdkApp?.name || 'Your Platform',
    callbackUrl,
    protocol: selectedSdkApp?.protocol || 'OIDC',
  };

  const snippet = buildSdkSnippet(platform, sdkCtx);

  const handleDownloadSdk = () => {
    const content = buildDownloadableSdkFile(sdkCtx);
    const blob = new Blob([content], { type: 'text/typescript' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'keystone-connect.ts';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleFetchDiscovery = async () => {
    setTestingSdk(true);
    setVerifyApiOut(null);
    try {
      const res = await fetch('/api/sdk/openid-configuration');
      const data = await res.json();
      setDiscoveryJson(JSON.stringify(data, null, 2));
    } catch (err) {
      setDiscoveryJson(`Error: ${err instanceof Error ? err.message : 'Request failed'}`);
    } finally {
      setTestingSdk(false);
    }
  };

  const handleTestSdkVerify = async () => {
    setTestingSdk(true);
    try {
      const res = await fetch('/api/sdk/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          prefix: sdkCtx.keyPrefix,
          app: sdkCtx.appName,
          protocol: sdkCtx.protocol,
          scopes: sdkCtx.scopes,
        }),
      });
      const data = await res.json();
      const limitHeader = res.headers.get('X-RateLimit-Limit');
      const remainingHeader = res.headers.get('X-RateLimit-Remaining');
      setVerifyApiOut(
        JSON.stringify(
          {
            httpStatus: res.status,
            ...(limitHeader ? { rateLimitHeaders: { limit: limitHeader, remaining: remainingHeader } } : {}),
            ...data,
          },
          null,
          2
        )
      );
    } catch (err) {
      setVerifyApiOut(`Error: ${err instanceof Error ? err.message : 'Verification failed'}`);
    } finally {
      setTestingSdk(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            API keys &amp; Universal Connect SDK
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Issue unlimited SHA-256 hashed API keys and generate one-click passwordless SSO adapters for web, mobile, and API platforms.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800">
            <button
              type="button"
              onClick={() => setTab('keys')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                tab === 'keys'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              API keys ({apiKeys.length})
            </button>
            <button
              type="button"
              onClick={() => setTab('sdk')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                tab === 'sdk'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Universal SDK
            </button>
          </div>
          <button
            type="button"
            onClick={onOpenIssueModal}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Plus className="h-3.5 w-3.5" />
            Issue key
          </button>
        </div>
      </div>

      {/* One-time reveal banner */}
      {revealedKey && (
        <section className="rounded-xl border border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/30 p-5 space-y-3">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-emerald-950 dark:text-emerald-200">
                Copy your new API key now — {revealedKey.name}
              </h2>
              <p className="text-xs text-emerald-800 dark:text-emerald-300 mt-0.5">
                For zero-knowledge security, only the SHA-256 hash is saved in Firestore. This secret will not be shown again.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setRevealedKey(null)}
              className="p-1 text-emerald-700 hover:bg-emerald-100 dark:hover:bg-emerald-900/40 rounded cursor-pointer"
              aria-label="Dismiss key reveal"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="flex flex-col sm:flex-row sm:items-center gap-2">
            <code className="flex-1 text-xs font-mono bg-white dark:bg-slate-950 border border-emerald-200 dark:border-emerald-800 rounded-lg px-3 py-2.5 text-slate-900 dark:text-slate-100 break-all">
              {revealedKey.rawKey}
            </code>
            <button
              type="button"
              onClick={() => {
                navigator.clipboard.writeText(revealedKey.rawKey);
                setCopiedKey(true);
                setTimeout(() => setCopiedKey(false), 1800);
              }}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-lg bg-emerald-800 text-white text-xs font-medium hover:bg-emerald-900 transition-colors cursor-pointer shrink-0"
            >
              {copiedKey ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedKey ? 'Copied' : 'Copy key'}
            </button>
          </div>
        </section>
      )}

      {tab === 'keys' ? (
        <div className="space-y-6">
          {/* Toolbar */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="relative w-full sm:max-w-xs">
              <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter by name, prefix, env..."
                className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>
            <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800">
              {(['all', 'active', 'revoked'] as const).map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setStatusFilter(s)}
                  className={`px-3 py-1 text-xs font-medium rounded-md capitalize transition-colors cursor-pointer ${
                    statusFilter === s
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {s}
                </button>
              ))}
            </div>
          </div>

          {/* Keys Table */}
          <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
            {filteredKeys.length === 0 ? (
              <div className="px-6 py-12 text-center">
                <KeyRound className="h-6 w-6 text-slate-400 mx-auto mb-2" />
                <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
                  No API keys found
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 mb-4">
                  Issue unlimited scoped keys for connecting external services, mobile apps, and APIs.
                </p>
                <button
                  type="button"
                  onClick={onOpenIssueModal}
                  className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 cursor-pointer"
                >
                  Issue first API key
                </button>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                    <tr>
                      <th className="px-6 py-2.5 font-medium">Key name</th>
                      <th className="px-4 py-2.5 font-medium">Prefix</th>
                      <th className="px-4 py-2.5 font-medium">Env / Status</th>
                      <th className="px-4 py-2.5 font-medium">Scopes</th>
                      <th className="px-4 py-2.5 font-medium">Expires</th>
                      <th className="px-4 py-2.5 font-medium text-right">Checks</th>
                      <th className="px-6 py-2.5 font-medium text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {filteredKeys.map((k) => (
                      <tr key={k.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                        <td className="px-6 py-3 font-medium text-slate-900 dark:text-white whitespace-nowrap">
                          {k.name}
                        </td>
                        <td className="px-4 py-3 font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap">
                          {k.prefix}…
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap text-slate-600 dark:text-slate-300">
                          {k.environment} ·{' '}
                          <span
                            className={
                              k.status === 'active'
                                ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                                : 'text-red-700 dark:text-red-400 font-medium'
                            }
                          >
                            {k.status}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {k.scopes.includes('*') ? 'wildcard (*)' : `${k.scopes.length} scope(s)`}
                        </td>
                        <td className="px-4 py-3 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {k.expiresAt ? new Date(k.expiresAt).toLocaleDateString() : 'Never'}
                        </td>
                        <td className="px-4 py-3 font-mono tabular-nums text-right text-slate-600 dark:text-slate-300">
                          {k.usageCount}
                        </td>
                        <td className="px-6 py-3 text-right whitespace-nowrap space-x-3">
                          <button
                            type="button"
                            onClick={() => {
                              setSdkKeyId(k.id);
                              setTab('sdk');
                            }}
                            className="font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                          >
                            SDK
                          </button>
                          {k.status === 'active' && (
                            <>
                              <button
                                type="button"
                                onClick={() => handleRotate(k)}
                                className="inline-flex items-center gap-1 font-medium text-slate-700 dark:text-slate-300 hover:underline cursor-pointer"
                              >
                                <RotateCw className="h-3 w-3" />
                                Rotate
                              </button>
                              <button
                                type="button"
                                onClick={() => handleRevoke(k)}
                                className="inline-flex items-center gap-1 font-medium text-red-700 dark:text-red-400 hover:underline cursor-pointer"
                              >
                                <Ban className="h-3 w-3" />
                                Revoke
                              </button>
                            </>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Local Zero-Knowledge Hash Verification Tool */}
          <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6">
            <div className="flex items-center gap-2 mb-1">
              <ShieldCheck className="h-4 w-4 text-blue-700 dark:text-blue-400" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Verify an API key locally (SHA-256)
              </h2>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
              Hashing happens inside your browser via Web Crypto API. The raw key never leaves your device.
            </p>
            <form onSubmit={handleVerifyRawKey} className="flex flex-col sm:flex-row gap-2">
              <input
                type="password"
                value={verifyInput}
                onChange={(e) => setVerifyInput(e.target.value)}
                placeholder="Paste an sk_live_... or sk_test_... key to verify"
                className="flex-1 px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
              <button
                type="submit"
                className="px-4 py-2 text-xs font-medium rounded-lg bg-slate-900 dark:bg-white text-white dark:text-slate-900 hover:bg-slate-800 dark:hover:bg-slate-200 transition-colors cursor-pointer whitespace-nowrap"
              >
                Verify hash
              </button>
            </form>
            {verifyResult && (
              <p
                className={`text-xs mt-3 ${
                  verifyResult.ok
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-red-700 dark:text-red-400'
                }`}
              >
                {verifyResult.text}
              </p>
            )}
          </section>
        </div>
      ) : (
        /* Universal Connect SDK Hub */
        <div className="space-y-6">
          <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-5">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Bind API key prefix
                </label>
                <select
                  value={selectedSdkKey?.id || ''}
                  onChange={(e) => setSdkKeyId(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                >
                  {activeKeys.length === 0 ? (
                    <option value="">ks_live_demo0000 (issue a key first)</option>
                  ) : (
                    activeKeys.map((k) => (
                      <option key={k.id} value={k.id}>
                        {k.name} — {k.prefix}
                      </option>
                    ))
                  )}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Target application
                </label>
                <select
                  value={selectedSdkApp?.id || ''}
                  onChange={(e) => setSdkAppId(e.target.value)}
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                >
                  {connectedApps.length === 0 ? (
                    <option value="">Your Platform (OIDC)</option>
                  ) : (
                    connectedApps.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name} ({a.protocol})
                      </option>
                    ))
                  )}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Callback / Redirect URI
                </label>
                <input
                  type="url"
                  value={callbackUrl}
                  onChange={(e) => setCallbackUrl(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                />
              </div>
            </div>

            {/* Platform selector */}
            <div className="flex flex-wrap gap-1.5 pt-2 border-t border-slate-100 dark:border-slate-800">
              {SDK_PLATFORMS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => setPlatform(p.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors cursor-pointer whitespace-nowrap ${
                    platform === p.id
                      ? 'border-blue-700 bg-blue-50 text-blue-800 dark:bg-blue-950/50 dark:text-blue-300 dark:border-blue-500'
                      : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                  }`}
                >
                  {p.label}
                </button>
              ))}
            </div>

            {/* Code snippet viewer */}
            <div className="rounded-xl overflow-hidden border border-slate-800 bg-slate-950">
              <div className="px-4 py-2.5 flex items-center justify-between border-b border-slate-800 text-xs text-slate-400">
                <span className="inline-flex items-center gap-2 font-mono">
                  <Terminal className="h-3.5 w-3.5" />
                  {SDK_PLATFORMS.find((p) => p.id === platform)?.label} ·{' '}
                  {SDK_PLATFORMS.find((p) => p.id === platform)?.runtime}
                </span>
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={handleDownloadSdk}
                    className="inline-flex items-center gap-1 text-slate-300 hover:text-white cursor-pointer"
                  >
                    <Download className="h-3.5 w-3.5" />
                    keystone-connect.ts
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(snippet);
                      setCopiedSnippet(true);
                      setTimeout(() => setCopiedSnippet(false), 1800);
                    }}
                    className="inline-flex items-center gap-1 text-blue-400 hover:text-blue-300 cursor-pointer"
                  >
                    {copiedSnippet ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedSnippet ? 'Copied' : 'Copy'}
                  </button>
                </div>
              </div>
              <pre className="p-4 text-xs font-mono text-slate-100 overflow-x-auto leading-relaxed max-h-[380px]">
                {snippet}
              </pre>
            </div>

            {/* Live Drop-In <UniversalConnectButton /> Sandbox */}
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-4 space-y-3">
              <div>
                <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
                  Live SDK sandbox — &lt;UniversalConnectButton /&gt;
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Runs real WebAuthn/ECDSA verification + OAuth 2.1 PKCE (S256) exchange + short-lived ES256 JWT (10 min) with rotating refresh token.
                </p>
              </div>
              <UniversalConnectButton
                clientId={sdkCtx.keyPrefix}
                redirectUri={callbackUrl}
                scopes={sdkCtx.scopes}
                subject={auth.currentUser?.uid || 'sandbox-subject'}
                email={auth.currentUser?.email || 'user@example.com'}
              />
            </div>

            {/* Live Server Discovery & Handshake Test */}
            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                type="button"
                disabled={testingSdk}
                onClick={handleFetchDiscovery}
                className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-700 cursor-pointer"
              >
                Fetch OIDC discovery JSON
              </button>
              <button
                type="button"
                disabled={testingSdk}
                onClick={async () => {
                  setTestingSdk(true);
                  setVerifyApiOut(null);
                  try {
                    const res = await fetch('/api/sdk/jwks.json');
                    setDiscoveryJson(JSON.stringify(await res.json(), null, 2));
                  } finally {
                    setTestingSdk(false);
                  }
                }}
                className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-700 cursor-pointer"
              >
                Fetch ES256 JWKS
              </button>
              <button
                type="button"
                disabled={testingSdk}
                onClick={handleTestSdkVerify}
                className="px-3.5 py-2 text-xs font-medium rounded-lg bg-slate-900 dark:bg-white text-white dark:text-slate-900 hover:bg-slate-800 dark:hover:bg-slate-200 cursor-pointer"
              >
                Test /api/sdk/verify handshake
              </button>
            </div>

            {(discoveryJson || verifyApiOut) && (
              <pre className="text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg p-4 overflow-x-auto max-h-64 text-slate-800 dark:text-slate-200">
                {verifyApiOut || discoveryJson}
              </pre>
            )}
          </section>

          <p className="text-xs text-slate-500 dark:text-slate-400">
            Last synced workspace keys: {apiKeys.length > 0 ? formatTimestamp(apiKeys[0].createdAt) : 'None issued yet'}. Never embed raw API keys in public browser bundles.
          </p>
        </div>
      )}

      {/* Issue New API Key Modal */}
      {issueModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 flex items-center justify-center p-4">
          <div className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between mb-4">
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                Issue new API key
              </h2>
              <button
                type="button"
                onClick={onCloseIssueModal}
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                aria-label="Close modal"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleIssue} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Key label
                </label>
                <input
                  type="text"
                  required
                  value={keyName}
                  onChange={(e) => setKeyName(e.target.value)}
                  placeholder="e.g. Mobile App Prod Gateway"
                  className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Environment
                  </label>
                  <select
                    value={env}
                    onChange={(e) => setEnv(e.target.value as 'production' | 'sandbox')}
                    className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                  >
                    <option value="production">Production</option>
                    <option value="sandbox">Sandbox</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Expiration
                  </label>
                  <select
                    value={expiryDays}
                    onChange={(e) => setExpiryDays(e.target.value)}
                    className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                  >
                    <option value="30">30 days</option>
                    <option value="90">90 days</option>
                    <option value="365">365 days</option>
                    <option value="never">Never</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Rate / min
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={1000000}
                    value={rateLimit}
                    onChange={(e) => setRateLimit(e.target.value)}
                    className="w-full px-2.5 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                  Granular scopes ({selectedScopes.length} selected)
                </label>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-44 overflow-y-auto p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950">
                  {API_KEY_SCOPES.map((sc) => (
                    <label key={sc.id} className="flex items-start gap-2 text-xs cursor-pointer">
                      <input
                        type="checkbox"
                        checked={selectedScopes.includes(sc.id)}
                        onChange={() => toggleScope(sc.id)}
                        className="mt-0.5 rounded border-slate-300 text-blue-700 focus:ring-blue-600"
                      />
                      <span className="text-slate-700 dark:text-slate-300">
                        <span className="font-mono text-[11px] block text-slate-900 dark:text-white">
                          {sc.id}
                        </span>
                        {sc.label}
                      </span>
                    </label>
                  ))}
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Allowed IP / CIDR (optional)
                </label>
                <input
                  type="text"
                  value={allowedIps}
                  onChange={(e) => setAllowedIps(e.target.value)}
                  placeholder="e.g. 203.0.113.0/24"
                  className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={onCloseIssueModal}
                  className="px-4 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isIssuing}
                  className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-60 cursor-pointer"
                >
                  {isIssuing ? 'Generating...' : 'Generate SHA-256 key'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
