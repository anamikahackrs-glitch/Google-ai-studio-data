import { useCallback, useEffect, useState } from 'react';
import { Plus, Trash2, KeyRound, RefreshCw } from 'lucide-react';
import { authFetch } from '../lib/apiClient';

interface RegisteredClient {
  clientId: string;
  name: string;
  redirectUris: string[];
  allowedScopes: string[];
  createdAt: string;
}

export function OAuthClientsPanel() {
  const [clients, setClients] = useState<RegisteredClient[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [clientId, setClientId] = useState('');
  const [name, setName] = useState('');
  const [redirectUri, setRedirectUri] = useState('https://');
  const [scopesText, setScopesText] = useState('openid profile email');

  const loadClients = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await authFetch('/api/oauth/clients');
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load OAuth clients.');
      setClients(data.clients ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load OAuth clients.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadClients();
  }, [loadClients]);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const redirectUris = redirectUri
        .split(',')
        .map((u) => u.trim())
        .filter(Boolean);
      const allowedScopes = scopesText
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await authFetch('/api/oauth/clients', {
        method: 'POST',
        body: JSON.stringify({
          clientId: clientId.trim(),
          name: name.trim(),
          redirectUris,
          allowedScopes,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Client registration failed.');
      setNotice(`Registered OAuth 2.1 client "${data.name}" (${data.clientId}).`);
      setClientId('');
      setName('');
      setRedirectUri('https://');
      await loadClients();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Client registration failed.');
    }
  };

  const handleDelete = async (id: string) => {
    setError(null);
    try {
      const res = await authFetch(`/api/oauth/clients/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to delete client.');
      setNotice(`Removed OAuth client "${id}".`);
      await loadClients();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete client.');
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
      <section className="lg:col-span-5 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-4">
        <div className="flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-blue-700 dark:text-blue-400" />
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Register OAuth 2.1 / OIDC client
          </h2>
        </div>
        <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
          External apps must use an allowlisted redirect URI and PKCE S256 with <span className="font-mono">/oauth/authorize</span>.
        </p>
        <form onSubmit={handleRegister} className="space-y-3">
          <input
            type="text"
            required
            value={clientId}
            onChange={(e) => setClientId(e.target.value)}
            placeholder="client_id (e.g. acme-web-portal)"
            className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
          />
          <input
            type="text"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="App display name"
            className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
          />
          <input
            type="text"
            required
            value={redirectUri}
            onChange={(e) => setRedirectUri(e.target.value)}
            placeholder="https://app.example.com/callback"
            className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
          />
          <input
            type="text"
            value={scopesText}
            onChange={(e) => setScopesText(e.target.value)}
            placeholder="openid profile email"
            className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            Register client
          </button>
        </form>
        {notice && <p className="text-xs text-emerald-700 dark:text-emerald-400">{notice}</p>}
        {error && <p className="text-xs text-red-700 dark:text-red-400">{error}</p>}
      </section>

      <section className="lg:col-span-7 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Allowlisted clients ({clients.length})
          </h2>
          <button
            type="button"
            onClick={loadClients}
            disabled={loading}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
        {clients.length === 0 ? (
          <p className="px-6 py-8 text-xs text-slate-500">No registered OAuth clients loaded yet.</p>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800">
            {clients.map((c) => (
              <div key={c.clientId} className="px-6 py-4 flex items-start justify-between gap-4">
                <div className="min-w-0 space-y-1">
                  <p className="text-sm font-semibold text-slate-900 dark:text-white">{c.name}</p>
                  <p className="text-xs font-mono text-blue-700 dark:text-blue-400">{c.clientId}</p>
                  <p className="text-[11px] font-mono text-slate-500 break-all">
                    Redirects: {c.redirectUris.join(', ')}
                  </p>
                  <p className="text-[11px] text-slate-500">Scopes: {c.allowedScopes.join(' · ')}</p>
                </div>
                <button
                  type="button"
                  onClick={() => handleDelete(c.clientId)}
                  className="p-2 rounded-lg text-slate-400 hover:text-red-600 hover:bg-red-50 dark:hover:bg-red-950/30 cursor-pointer shrink-0"
                  aria-label={`Delete ${c.name}`}
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
