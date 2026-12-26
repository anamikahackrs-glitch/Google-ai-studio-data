import { useState } from 'react';
import {
  RefreshCw,
  CheckCircle2,
  ExternalLink,
  FolderOpen,
  Calendar,
  Mail,
  Users,
  ShieldCheck,
  LogOut,
  Globe2,
} from 'lucide-react';
import {
  clearWorkspaceAccessToken,
  connectGoogleWorkspace,
  getWorkspaceAccessToken,
} from '../lib/firebase';
import {
  fetchCalendarEvents,
  fetchDriveFiles,
  fetchGmailHeaders,
  fetchGoogleContacts,
  fetchGoogleProfile,
  type GoogleCalendarEventItem,
  type GoogleContactItem,
  type GoogleDriveFileItem,
  type GoogleGmailMessageItem,
  type GoogleProfileData,
  type WorkspaceAuthError,
} from '../lib/googleWorkspace';
import { OPEN_STANDARDS_ENDPOINTS, REFERENCE_GITHUB_REPOS } from '../data/ecosystem';

interface WorkspaceSnapshot {
  profile: GoogleProfileData | null;
  files: GoogleDriveFileItem[];
  events: GoogleCalendarEventItem[];
  messages: GoogleGmailMessageItem[];
  contacts: GoogleContactItem[];
}

export function GoogleWorkspacePanel() {
  const [connecting, setConnecting] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [connected, setConnected] = useState(() => Boolean(getWorkspaceAccessToken()));
  const [data, setData] = useState<WorkspaceSnapshot>({
    profile: null,
    files: [],
    events: [],
    messages: [],
    contacts: [],
  });
  const [standardsCheck, setStandardsCheck] = useState<
    { endpoint: string; ok: boolean; status: number; summary: string }[] | null
  >(null);
  const [checkingStandards, setCheckingStandards] = useState(false);

  const loadWorkspaceData = async (token: string) => {
    setLoading(true);
    setError(null);
    try {
      const [profileRes, filesRes, eventsRes, gmailRes, contactsRes] = await Promise.allSettled([
        fetchGoogleProfile(token),
        fetchDriveFiles(token),
        fetchCalendarEvents(token),
        fetchGmailHeaders(token),
        fetchGoogleContacts(token),
      ]);

      const anyUnauthorized = [profileRes, filesRes, eventsRes, gmailRes, contactsRes].some(
        (r) => r.status === 'rejected' && (r.reason as WorkspaceAuthError)?.status === 401
      );
      if (anyUnauthorized) {
        clearWorkspaceAccessToken();
        setConnected(false);
        setError('Google session expired. Click Connect Google Workspace to sign in again.');
        return;
      }

      setData({
        profile: profileRes.status === 'fulfilled' ? profileRes.value : null,
        files: filesRes.status === 'fulfilled' ? filesRes.value : [],
        events: eventsRes.status === 'fulfilled' ? eventsRes.value : [],
        messages: gmailRes.status === 'fulfilled' ? gmailRes.value : [],
        contacts: contactsRes.status === 'fulfilled' ? contactsRes.value : [],
      });

      const failedCount = [profileRes, filesRes, eventsRes, gmailRes, contactsRes].filter(
        (r) => r.status === 'rejected'
      ).length;
      if (failedCount > 0) {
        setError(
          `${failedCount} Google service(s) could not be loaded (API may not yet be enabled or permission was skipped).`
        );
      }
    } finally {
      setLoading(false);
    }
  };

  const handleConnect = async () => {
    setConnecting(true);
    setError(null);
    try {
      const { accessToken } = await connectGoogleWorkspace();
      setConnected(true);
      await loadWorkspaceData(accessToken);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Sign-in was cancelled or blocked. Please allow pop-ups and try again.'
      );
    } finally {
      setConnecting(false);
    }
  };

  const handleDisconnect = () => {
    clearWorkspaceAccessToken();
    setConnected(false);
    setData({ profile: null, files: [], events: [], messages: [], contacts: [] });
    setError(null);
  };

  const handleRefresh = async () => {
    const token = getWorkspaceAccessToken();
    if (!token) {
      setConnected(false);
      setError('No active Google token in memory. Reconnect to refresh live data.');
      return;
    }
    await loadWorkspaceData(token);
  };

  const handleRunStandardsCheck = async () => {
    setCheckingStandards(true);
    try {
      const results = await Promise.all(
        OPEN_STANDARDS_ENDPOINTS.map(async (spec) => {
          const res = await fetch(spec.endpoint);
          const json = await res.json().catch(() => ({}));
          const summary =
            spec.id === 'jwks'
              ? `${Array.isArray(json.keys) ? json.keys.length : 0} ES256 key(s)`
              : spec.id === 'webauthn-ror'
              ? `${Array.isArray(json.origins) ? json.origins.length : 0} trusted origin(s)`
              : String(json.issuer || 'Valid JSON');
          return { endpoint: spec.endpoint, ok: res.ok, status: res.status, summary };
        })
      );
      setStandardsCheck(results);
    } finally {
      setCheckingStandards(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Live Google Workspace Trusted Connectors */}
      <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Google Workspace trusted connectors (live read-only)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Uses official Google sign-in with least-privilege permissions for Profile, Drive file metadata, Calendar schedules, Gmail headers, and Contacts. Tokens stay strictly in memory.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {connected ? (
              <>
                <button
                  type="button"
                  disabled={loading}
                  onClick={handleRefresh}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-60 cursor-pointer whitespace-nowrap"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
                  Refresh live data
                </button>
                <button
                  type="button"
                  onClick={handleDisconnect}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-red-200 dark:border-red-900 text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 cursor-pointer whitespace-nowrap"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  Clear token
                </button>
              </>
            ) : (
              <button
                type="button"
                disabled={connecting}
                onClick={handleConnect}
                className="inline-flex items-center gap-2.5 px-4 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white text-xs font-medium hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-60 cursor-pointer whitespace-nowrap"
              >
                <svg className="h-4 w-4 shrink-0" viewBox="0 0 48 48" aria-hidden="true">
                  <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" />
                  <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" />
                  <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" />
                  <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" />
                </svg>
                {connecting ? 'Connecting Google...' : 'Connect Google Workspace'}
              </button>
            )}
          </div>
        </div>

        {error && (
          <div className="rounded-lg border border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/30 px-4 py-3 text-xs text-amber-900 dark:text-amber-200">
            {error}
          </div>
        )}

        {!connected ? (
          <div className="rounded-lg border border-dashed border-slate-300 dark:border-slate-700 px-6 py-8 text-center text-xs text-slate-500 dark:text-slate-400">
            Connect Google Workspace above to inspect live read-only data from your Google account. No sample or placeholder data is shown.
          </div>
        ) : loading ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {[0, 1, 2, 3].map((i) => (
              <div
                key={i}
                className="h-28 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 animate-pulse"
              />
            ))}
          </div>
        ) : (
          <div className="space-y-4">
            {data.profile && (
              <div className="flex items-center gap-3 p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-xs">
                <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                <div className="min-w-0">
                  <p className="font-semibold text-slate-900 dark:text-white truncate">
                    {data.profile.name || data.profile.email}
                  </p>
                  <p className="text-slate-500 dark:text-slate-400 font-mono truncate">
                    {data.profile.email} · verified: {String(Boolean(data.profile.email_verified))}
                  </p>
                </div>
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 space-y-2">
                <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
                  <FolderOpen className="h-4 w-4 text-blue-700 dark:text-blue-400" />
                  Google Drive ({data.files.length})
                </div>
                {data.files.length === 0 ? (
                  <p className="text-slate-500 dark:text-slate-400">No Drive files returned.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {data.files.map((f) => (
                      <li key={f.id} className="truncate text-slate-700 dark:text-slate-300">
                        {f.name}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 space-y-2">
                <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
                  <Calendar className="h-4 w-4 text-blue-700 dark:text-blue-400" />
                  Google Calendar ({data.events.length})
                </div>
                {data.events.length === 0 ? (
                  <p className="text-slate-500 dark:text-slate-400">No upcoming events found.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {data.events.map((ev) => (
                      <li key={ev.id} className="truncate text-slate-700 dark:text-slate-300">
                        {ev.summary || '(Untitled event)'}{' '}
                        <span className="font-mono text-slate-500 dark:text-slate-400">
                          {ev.start?.dateTime?.slice(0, 10) || ev.start?.date || ''}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 space-y-2">
                <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
                  <Mail className="h-4 w-4 text-blue-700 dark:text-blue-400" />
                  Gmail headers ({data.messages.length})
                </div>
                {data.messages.length === 0 ? (
                  <p className="text-slate-500 dark:text-slate-400">No message headers returned.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {data.messages.map((m) => (
                      <li key={m.id} className="truncate text-slate-700 dark:text-slate-300">
                        {m.subject}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 space-y-2">
                <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
                  <Users className="h-4 w-4 text-blue-700 dark:text-blue-400" />
                  Google Contacts ({data.contacts.length})
                </div>
                {data.contacts.length === 0 ? (
                  <p className="text-slate-500 dark:text-slate-400">No contacts returned.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {data.contacts.map((c) => (
                      <li key={c.resourceName} className="truncate text-slate-700 dark:text-slate-300">
                        {c.displayName} <span className="font-mono text-slate-500">{c.email}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Open Standards Discovery Conformance */}
      <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-blue-700 dark:text-blue-400" />
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Global open-standards discovery (.well-known)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Standard OAuth 2.1, OIDC Core 1.0, JWKS, and W3C WebAuthn metadata endpoints for zero-rewrite third-party integration.
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={checkingStandards}
            onClick={handleRunStandardsCheck}
            className="px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-60 cursor-pointer whitespace-nowrap shrink-0"
          >
            {checkingStandards ? 'Checking...' : 'Run conformance check'}
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="px-6 py-2.5 font-medium">Standard</th>
                <th className="px-4 py-2.5 font-medium">Discovery Path</th>
                <th className="px-4 py-2.5 font-medium">Spec</th>
                <th className="px-6 py-2.5 font-medium">Live Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {OPEN_STANDARDS_ENDPOINTS.map((spec) => {
                const check = standardsCheck?.find((c) => c.endpoint === spec.endpoint);
                return (
                  <tr key={spec.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="px-6 py-3 font-medium text-slate-900 dark:text-white whitespace-nowrap">
                      {spec.protocol}
                    </td>
                    <td className="px-4 py-3 font-mono text-blue-700 dark:text-blue-400 whitespace-nowrap">
                      {spec.endpoint}
                    </td>
                    <td className="px-4 py-3 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {spec.rfcOrSpec}
                    </td>
                    <td className="px-6 py-3 font-mono whitespace-nowrap">
                      {check ? (
                        <span
                          className={
                            check.ok
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : 'text-red-700 dark:text-red-400'
                          }
                        >
                          {check.status} · {check.summary}
                        </span>
                      ) : (
                        <span className="text-slate-400">Ready</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Curated Open-Source GitHub Reference Ecosystem */}
      <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-4">
        <div className="flex items-center gap-2">
          <Globe2 className="h-4 w-4 text-slate-600 dark:text-slate-400" />
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Open-source GitHub reference ecosystem
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Official libraries and reference servers compatible with Keystone&apos;s standard OAuth 2.1, OIDC, and WebAuthn endpoints.
            </p>
          </div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
          {REFERENCE_GITHUB_REPOS.map((item) => (
            <div
              key={item.id}
              className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 flex flex-col justify-between gap-2"
            >
              <div className="space-y-1">
                <a
                  href={item.url}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 font-mono font-semibold text-blue-700 dark:text-blue-400 hover:underline"
                >
                  {item.repo}
                  <ExternalLink className="h-3 w-3" />
                </a>
                <p className="text-slate-500 dark:text-slate-400 font-medium">{item.category}</p>
                <p className="text-slate-600 dark:text-slate-300 leading-relaxed">{item.role}</p>
              </div>
              <code className="text-[11px] font-mono text-slate-500 dark:text-slate-400 pt-1">
                {item.installHint}
              </code>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
