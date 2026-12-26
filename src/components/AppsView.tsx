import { useMemo, useState } from 'react';
import {
  Search,
  Plus,
  ArrowUpRight,
  Fingerprint,
  X,
  Copy,
  Check,
  Trash2,
  ExternalLink,
} from 'lucide-react';
import { GLOBAL_APP_CATALOG } from '../data/catalog';
import { isValidHttpUrl } from '../lib/validation';
import { generateSignedAssertionPreview } from '../lib/crypto';
import { verifyBiometricChallenge } from '../lib/webauthn';
import { GoogleWorkspacePanel } from './GoogleWorkspacePanel';
import { OAuthClientsPanel } from './OAuthClientsPanel';
import type { AppCategory, CatalogApp, ConnectedApp, SsoProtocol } from '../types/keystone';

interface AppsViewProps {
  connectedApps: ConnectedApp[];
  userEmail: string;
  userUid: string;
  onConnectCatalogApp: (app: CatalogApp) => Promise<void>;
  onConnectCustomApp: (input: {
    name: string;
    category: AppCategory;
    protocol: SsoProtocol;
    endpointUrl: string;
    scopes: string[];
  }) => Promise<void>;
  onToggleAppStatus: (app: ConnectedApp, next: ConnectedApp['status']) => Promise<void>;
  onDeleteApp: (app: ConnectedApp) => Promise<void>;
  customModalOpen: boolean;
  onCloseCustomModal: () => void;
  onOpenCustomModal: () => void;
  launchApp: ConnectedApp | null;
  onSetLaunchApp: (app: ConnectedApp | null) => void;
}

const CATEGORIES: { id: 'all' | AppCategory; label: string }[] = [
  { id: 'all', label: 'All apps' },
  { id: 'productivity', label: 'Productivity' },
  { id: 'cloud', label: 'Cloud & Dev' },
  { id: 'security', label: 'Security' },
  { id: 'finance', label: 'Finance' },
  { id: 'ai', label: 'AI & APIs' },
  { id: 'custom', label: 'Custom' },
];

export function AppsView({
  connectedApps,
  userEmail,
  userUid,
  onConnectCatalogApp,
  onConnectCustomApp,
  onToggleAppStatus,
  onDeleteApp,
  customModalOpen,
  onCloseCustomModal,
  onOpenCustomModal,
  launchApp,
  onSetLaunchApp,
}: AppsViewProps) {
  const [activeTab, setActiveTab] = useState<'catalog' | 'google' | 'oauth'>('catalog');
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<'all' | AppCategory>('all');
  const [busyId, setBusyId] = useState<string | null>(null);

  // Custom app form state
  const [customName, setCustomName] = useState('');
  const [customUrl, setCustomUrl] = useState('https://');
  const [customCategory, setCustomCategory] = useState<AppCategory>('custom');
  const [customProtocol, setCustomProtocol] = useState<SsoProtocol>('OIDC');
  const [customScopes, setCustomScopes] = useState('openid, profile, email');
  const [formError, setFormError] = useState<string | null>(null);

  // SSO Launch handshake drawer state
  const [verifyingBiometric, setVerifyingBiometric] = useState(false);
  const [verifiedMethod, setVerifiedMethod] = useState<string | null>(null);
  const [assertionToken, setAssertionToken] = useState<string | null>(null);
  const [copiedAssertion, setCopiedAssertion] = useState(false);

  const connectedByCatalog = useMemo(() => {
    const map = new Map<string, ConnectedApp>();
    connectedApps.forEach((a) => map.set(a.catalogId, a));
    return map;
  }, [connectedApps]);

  const customOnlyApps = useMemo(
    () => connectedApps.filter((a) => !GLOBAL_APP_CATALOG.some((c) => c.id === a.catalogId)),
    [connectedApps]
  );

  const filteredCatalog = useMemo(() => {
    const q = search.trim().toLowerCase();
    return GLOBAL_APP_CATALOG.filter((item) => {
      if (category !== 'all' && item.category !== category) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.vendor.toLowerCase().includes(q) ||
        item.protocol.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q)
      );
    });
  }, [search, category]);

  const handleConnect = async (item: CatalogApp) => {
    setBusyId(item.id);
    try {
      await onConnectCatalogApp(item);
    } finally {
      setBusyId(null);
    }
  };

  const handleCustomSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!customName.trim()) {
      setFormError('Enter an application or API name.');
      return;
    }
    if (!isValidHttpUrl(customUrl)) {
      setFormError('Endpoint URL must be a valid https:// or http:// address.');
      return;
    }
    const scopes = customScopes
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 12);

    setBusyId('custom-create');
    try {
      await onConnectCustomApp({
        name: customName.trim(),
        category: customCategory,
        protocol: customProtocol,
        endpointUrl: customUrl.trim(),
        scopes: scopes.length ? scopes : ['openid'],
      });
      setCustomName('');
      setCustomUrl('https://');
      onCloseCustomModal();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to connect custom endpoint.');
    } finally {
      setBusyId(null);
    }
  };

  const handleOpenLaunch = (app: ConnectedApp) => {
    setVerifiedMethod(null);
    setAssertionToken(null);
    setCopiedAssertion(false);
    onSetLaunchApp(app);
  };

  const handleVerifyAndMintAssertion = async () => {
    if (!launchApp) return;
    setVerifyingBiometric(true);
    try {
      const result = await verifyBiometricChallenge();
      if (result.verified) {
        setVerifiedMethod(
          result.method === 'webauthn_passkey'
            ? 'Hardware WebAuthn Passkey'
            : 'ECDSA P-256 Trusted Device Fallback'
        );
        const token = generateSignedAssertionPreview({
          email: userEmail,
          uid: userUid,
          appName: launchApp.name,
          protocol: launchApp.protocol,
          scopes: launchApp.scopes,
          clientId: launchApp.ssoClientId || launchApp.id,
        });
        setAssertionToken(token);
      }
    } finally {
      setVerifyingBiometric(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            App directory &amp; one-tap SSO
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Connect any web app, Google Workspace service, or OAuth 2.1 / OIDC endpoint using open global standards.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800">
            <button
              type="button"
              onClick={() => setActiveTab('catalog')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                activeTab === 'catalog'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              SSO catalog
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('google')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                activeTab === 'google'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Google &amp; standards
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('oauth')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                activeTab === 'oauth'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              OAuth clients
            </button>
          </div>
          <button
            type="button"
            onClick={onOpenCustomModal}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 transition-colors cursor-pointer shrink-0 whitespace-nowrap"
          >
            <Plus className="h-3.5 w-3.5" />
            Add custom app
          </button>
        </div>
      </div>

      {activeTab === 'google' ? (
        <GoogleWorkspacePanel />
      ) : activeTab === 'oauth' ? (
        <OAuthClientsPanel />
      ) : (
        <>
      {/* Filter Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="relative w-full lg:max-w-xs">
          <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search apps, vendors, protocols..."
            className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
          />
        </div>
        <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80">
          {CATEGORIES.map((cat) => (
            <button
              key={cat.id}
              type="button"
              onClick={() => setCategory(cat.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                category === cat.id
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {cat.label}
            </button>
          ))}
        </div>
      </div>

      {/* Custom User-Added Apps */}
      {customOnlyApps.length > 0 && (category === 'all' || category === 'custom') && (
        <section className="space-y-3">
          <h2 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
            Custom integrations ({customOnlyApps.length})
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {customOnlyApps.map((app) => (
              <div
                key={app.id}
                className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-5 flex flex-col justify-between gap-4"
              >
                <div>
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-white truncate">
                        {app.name}
                      </h3>
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 truncate">
                        {app.protocol} · {app.status === 'connected' ? 'Connected' : 'Revoked'}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => onDeleteApp(app)}
                      aria-label={`Remove ${app.name}`}
                      className="p-1.5 rounded-md text-slate-400 hover:text-red-600 hover:bg-red-50 dark:hover:bg-red-950/30 transition-colors cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                  <p className="text-xs font-mono text-slate-500 dark:text-slate-400 truncate mt-3">
                    {app.endpointUrl}
                  </p>
                </div>
                <div className="flex items-center justify-between gap-2 pt-3 border-t border-slate-100 dark:border-slate-800">
                  <button
                    type="button"
                    onClick={() => handleOpenLaunch(app)}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                  >
                    SSO Launch
                    <ArrowUpRight className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      onToggleAppStatus(app, app.status === 'connected' ? 'revoked' : 'connected')
                    }
                    className="text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-red-700 dark:hover:text-red-400 cursor-pointer"
                  >
                    {app.status === 'connected' ? 'Revoke' : 'Reconnect'}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Global Catalog Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {filteredCatalog.map((item) => {
          const existing = connectedByCatalog.get(item.id);
          const isConnected = existing?.status === 'connected';
          return (
            <div
              key={item.id}
              className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-5 flex flex-col justify-between gap-4 hover:border-slate-300 dark:hover:border-slate-700 transition-colors"
            >
              <div>
                <div className="flex items-start gap-3">
                  <div
                    className="h-10 w-10 rounded-lg text-white font-display font-bold text-xs flex items-center justify-center shrink-0"
                    style={{ backgroundColor: item.accentColor }}
                    aria-hidden="true"
                  >
                    {item.monogram}
                  </div>
                  <div className="min-w-0 flex-1">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white truncate">
                      {item.name}
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 truncate">
                      {item.vendor} · {item.protocol}
                      {isConnected ? ' · Connected' : existing ? ' · Revoked' : ''}
                    </p>
                  </div>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed mt-3">
                  {item.description}
                </p>
              </div>

              <div className="flex items-center justify-between gap-2 pt-3 border-t border-slate-100 dark:border-slate-800">
                {isConnected && existing ? (
                  <>
                    <button
                      type="button"
                      onClick={() => handleOpenLaunch(existing)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 dark:bg-white text-white dark:text-slate-900 text-xs font-medium hover:bg-slate-800 dark:hover:bg-slate-200 transition-colors cursor-pointer"
                    >
                      Launch SSO
                      <ArrowUpRight className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => onToggleAppStatus(existing, 'revoked')}
                      className="text-xs font-medium text-red-700 dark:text-red-400 hover:underline cursor-pointer"
                    >
                      Revoke
                    </button>
                  </>
                ) : existing ? (
                  <>
                    <button
                      type="button"
                      onClick={() => onToggleAppStatus(existing, 'connected')}
                      className="px-3 py-1.5 rounded-lg border border-blue-700 text-blue-700 dark:text-blue-400 dark:border-blue-500 text-xs font-medium hover:bg-blue-50 dark:hover:bg-blue-950/30 transition-colors cursor-pointer"
                    >
                      Reconnect
                    </button>
                    <button
                      type="button"
                      onClick={() => onDeleteApp(existing)}
                      className="text-xs text-slate-500 hover:text-red-600 cursor-pointer"
                    >
                      Remove
                    </button>
                  </>
                ) : (
                  <>
                    <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      {item.defaultScopes.length} scope(s)
                    </span>
                    <button
                      type="button"
                      disabled={busyId === item.id}
                      onClick={() => handleConnect(item)}
                      className="px-3.5 py-1.5 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-60 transition-colors cursor-pointer"
                    >
                      {busyId === item.id ? 'Connecting...' : 'Connect'}
                    </button>
                  </>
                )}
              </div>
            </div>
          );
        })}
      </div>
        </>
      )}

      {/* Add Custom App Modal */}
      {customModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 flex items-center justify-center p-4">
          <div className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
            <div className="flex items-center justify-between mb-4">
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                Connect custom application or API
              </h2>
              <button
                type="button"
                onClick={onCloseCustomModal}
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                aria-label="Close modal"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleCustomSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Application / Service name
                </label>
                <input
                  type="text"
                  required
                  value={customName}
                  onChange={(e) => setCustomName(e.target.value)}
                  placeholder="e.g. Internal ERP Portal"
                  className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  SSO / API endpoint URL
                </label>
                <input
                  type="url"
                  required
                  value={customUrl}
                  onChange={(e) => setCustomUrl(e.target.value)}
                  placeholder="https://sso.example.com/callback"
                  className="w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Protocol
                  </label>
                  <select
                    value={customProtocol}
                    onChange={(e) => setCustomProtocol(e.target.value as SsoProtocol)}
                    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                  >
                    <option value="OIDC">OIDC</option>
                    <option value="SAML 2.0">SAML 2.0</option>
                    <option value="OAuth 2.0">OAuth 2.0</option>
                    <option value="API Bearer">API Bearer</option>
                    <option value="Custom">Custom</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Category
                  </label>
                  <select
                    value={customCategory}
                    onChange={(e) => setCustomCategory(e.target.value as AppCategory)}
                    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                  >
                    <option value="custom">Custom</option>
                    <option value="productivity">Productivity</option>
                    <option value="cloud">Cloud &amp; Dev</option>
                    <option value="security">Security</option>
                    <option value="finance">Finance</option>
                    <option value="ai">AI &amp; APIs</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Granted scopes (comma-separated)
                </label>
                <input
                  type="text"
                  value={customScopes}
                  onChange={(e) => setCustomScopes(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                />
              </div>
              {formError && (
                <p className="text-xs text-red-700 dark:text-red-400">{formError}</p>
              )}
              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={onCloseCustomModal}
                  className="px-4 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busyId === 'custom-create'}
                  className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-60 cursor-pointer"
                >
                  {busyId === 'custom-create' ? 'Connecting...' : 'Connect endpoint'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* SSO Handshake & Launch Modal */}
      {launchApp && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 flex items-center justify-center p-4">
          <div className="w-full max-w-xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                  SSO handshake — {launchApp.name}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  {launchApp.protocol} · Client ID: {launchApp.ssoClientId || launchApp.id}
                </p>
              </div>
              <button
                type="button"
                onClick={() => onSetLaunchApp(null)}
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                aria-label="Close handshake dialog"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-4 space-y-2 text-xs">
              <div className="flex justify-between gap-4">
                <span className="text-slate-500">Target endpoint</span>
                <span className="font-mono text-slate-900 dark:text-slate-100 truncate">
                  {launchApp.endpointUrl}
                </span>
              </div>
              <div className="flex justify-between gap-4">
                <span className="text-slate-500">Identity subject</span>
                <span className="font-mono text-slate-900 dark:text-slate-100 truncate">
                  {userEmail}
                </span>
              </div>
              <div className="flex justify-between gap-4">
                <span className="text-slate-500">Granted scopes</span>
                <span className="font-mono text-slate-900 dark:text-slate-100 truncate">
                  {launchApp.scopes.join(' ')}
                </span>
              </div>
            </div>

            {!assertionToken ? (
              <button
                type="button"
                onClick={handleVerifyAndMintAssertion}
                disabled={verifyingBiometric}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 disabled:opacity-60 transition-colors cursor-pointer"
              >
                <Fingerprint className="h-4 w-4" />
                {verifyingBiometric
                  ? 'Verifying biometric passkey...'
                  : 'Verify passkey & generate SSO assertion'}
              </button>
            ) : (
              <div className="space-y-3">
                <p className="text-xs font-medium text-emerald-700 dark:text-emerald-400">
                  Verified via {verifiedMethod} · Signed assertion ready
                </p>
                <div className="relative">
                  <pre className="text-[11px] font-mono bg-slate-950 text-slate-200 rounded-lg p-3 overflow-x-auto max-h-36 break-all whitespace-pre-wrap">
                    {assertionToken}
                  </pre>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(assertionToken);
                      setCopiedAssertion(true);
                      setTimeout(() => setCopiedAssertion(false), 1800);
                    }}
                    className="mt-2 inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                  >
                    {copiedAssertion ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedAssertion ? 'Copied assertion preview' : 'Copy signed assertion'}
                  </button>
                </div>
              </div>
            )}

            <div className="flex items-center justify-between pt-2 border-t border-slate-100 dark:border-slate-800">
              <a
                href={isValidHttpUrl(launchApp.endpointUrl) ? launchApp.endpointUrl : '#'}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline"
              >
                Open {launchApp.name}
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
              <button
                type="button"
                onClick={() => onSetLaunchApp(null)}
                className="px-4 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 cursor-pointer"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
