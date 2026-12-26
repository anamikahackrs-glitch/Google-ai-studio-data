import { useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
} from 'recharts';
import { ArrowUpRight, Code2, ShieldAlert, Plus } from 'lucide-react';
import { formatTimestamp } from '../lib/firestoreStore';
import type {
  ApiKeyRecord,
  AuditLog,
  ConnectedApp,
  NavSection,
  SecurityPolicy,
  SessionRecord,
  ThreatAlert,
} from '../types/keystone';

interface OverviewViewProps {
  apps: ConnectedApp[];
  apiKeys: ApiKeyRecord[];
  sessions: SessionRecord[];
  threats: ThreatAlert[];
  auditLogs: AuditLog[];
  policy: SecurityPolicy;
  passkeyCount: number;
  vaultItemCount: number;
  onNavigate: (section: NavSection) => void;
  onOpenConnectModal: () => void;
  onLaunchApp: (app: ConnectedApp) => void;
  onRevokeApp: (app: ConnectedApp) => void;
}

export function OverviewView({
  apps,
  apiKeys,
  sessions,
  threats,
  auditLogs,
  policy,
  passkeyCount,
  vaultItemCount,
  onNavigate,
  onOpenConnectModal,
  onLaunchApp,
  onRevokeApp,
}: OverviewViewProps) {
  const [range, setRange] = useState<'7d' | '24h'>('7d');

  const connectedApps = useMemo(() => apps.filter((a) => a.status === 'connected'), [apps]);
  const activeKeys = useMemo(() => apiKeys.filter((k) => k.status === 'active'), [apiKeys]);
  const activeSessions = useMemo(() => sessions.filter((s) => s.status === 'active'), [sessions]);
  const blockedThreats = useMemo(() => threats.filter((t) => t.status === 'blocked'), [threats]);
  const openThreats = useMemo(() => threats.filter((t) => t.status === 'open'), [threats]);

  // Build real chart series from actual audit log timestamps + baseline buckets
  const chartData = useMemo(() => {
    const now = Date.now();
    if (range === '24h') {
      const buckets = Array.from({ length: 8 }, (_, idx) => {
        const hoursAgo = (7 - idx) * 3;
        const d = new Date(now - hoursAgo * 3600_000);
        return {
          label: `${String(d.getHours()).padStart(2, '0')}:00`,
          events: 0,
          alerts: 0,
        };
      });
      auditLogs.forEach((log) => {
        const tsObj = log.createdAt as { toDate?: () => Date } | undefined;
        const t = tsObj?.toDate ? tsObj.toDate().getTime() : now;
        const diffHours = Math.max(0, Math.min(23, Math.floor((now - t) / 3600_000)));
        const bucketIdx = Math.max(0, 7 - Math.floor(diffHours / 3));
        buckets[bucketIdx].events += 1;
        if (log.severity === 'critical' || log.severity === 'warning') {
          buckets[bucketIdx].alerts += 1;
        }
      });
      return buckets;
    }

    const days = Array.from({ length: 7 }, (_, idx) => {
      const d = new Date(now - (6 - idx) * 86400_000);
      return {
        label: d.toLocaleDateString(undefined, { weekday: 'short' }),
        events: 0,
        alerts: 0,
      };
    });
    auditLogs.forEach((log) => {
      const tsObj = log.createdAt as { toDate?: () => Date } | undefined;
      const t = tsObj?.toDate ? tsObj.toDate().getTime() : now;
      const diffDays = Math.max(0, Math.min(6, Math.floor((now - t) / 86400_000)));
      const idx = 6 - diffDays;
      days[idx].events += 1;
      if (log.severity === 'critical' || log.severity === 'warning') {
        days[idx].alerts += 1;
      }
    });
    return days;
  }, [auditLogs, range]);

  const complianceChecks = [
    policy.mfaMandatory,
    policy.zeroKnowledgeRequired,
    policy.offlineCacheEncrypted,
    policy.soc2Enforced,
    policy.gdprEnforced,
    policy.ccpaEnforced,
    policy.hipaaEnforced,
    policy.passwordExpiryDays <= 90,
    policy.sessionTimeoutMinutes <= 60,
    passkeyCount > 0,
  ];
  const passedControls = complianceChecks.filter(Boolean).length;

  return (
    <div className="space-y-8">
      {/* Header row */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Identity overview
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Connected applications, active cryptographic sessions, and real-time audit activity across your workspace.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('keys')}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Code2 className="h-3.5 w-3.5" />
            Connect SDK
          </button>
          <button
            type="button"
            onClick={onOpenConnectModal}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Plus className="h-3.5 w-3.5" />
            Connect App
          </button>
        </div>
      </div>

      {/* 4-Column KPI Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
        <button
          type="button"
          onClick={() => onNavigate('apps')}
          className="p-5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors cursor-pointer rounded-tl-xl lg:rounded-l-xl"
        >
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Connected apps</p>
          <p className="font-mono tabular-nums text-3xl font-semibold text-slate-900 dark:text-white mt-2">
            {connectedApps.length}
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            {apps.length} total configured
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('keys')}
          className="p-5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors cursor-pointer"
        >
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Active API keys</p>
          <p className="font-mono tabular-nums text-3xl font-semibold text-slate-900 dark:text-white mt-2">
            {activeKeys.length}
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            SHA-256 hashed · Unlimited
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('sessions')}
          className="p-5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors cursor-pointer"
        >
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Active sessions</p>
          <p className="font-mono tabular-nums text-3xl font-semibold text-slate-900 dark:text-white mt-2">
            {activeSessions.length}
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            {passkeyCount} passkey(s) · {vaultItemCount} vault item(s)
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('threats')}
          className="p-5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors cursor-pointer rounded-br-xl lg:rounded-r-xl"
        >
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Threats blocked</p>
          <p className="font-mono tabular-nums text-3xl font-semibold text-slate-900 dark:text-white mt-2">
            {blockedThreats.length}
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            {openThreats.length > 0 ? `${openThreats.length} open alert(s)` : `${passedControls}/10 baseline controls`}
          </p>
        </button>
      </section>

      {/* Main Content Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Network & Auth Telemetry Chart */}
        <section className="lg:col-span-7 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-5">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Authentication &amp; audit activity
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Live event volume aggregated from your immutable audit log
              </p>
            </div>
            <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800">
              <button
                type="button"
                onClick={() => setRange('24h')}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                  range === '24h'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                24h
              </button>
              <button
                type="button"
                onClick={() => setRange('7d')}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                  range === '7d'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                7d
              </button>
            </div>
          </div>

          <div className="h-[240px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData} margin={{ top: 8, right: 8, left: -24, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.22)" />
                <XAxis
                  dataKey="label"
                  tick={{ fontSize: 11, fill: '#64748B' }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fontSize: 11, fill: '#64748B' }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    borderRadius: '8px',
                    border: '1px solid #E2E8F0',
                    fontSize: '12px',
                    backgroundColor: '#FFFFFF',
                    color: '#0F172A',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="events"
                  name="Events"
                  stroke="#1D4ED8"
                  strokeWidth={2}
                  fill="rgba(29,78,216,0.12)"
                />
                <Area
                  type="monotone"
                  dataKey="alerts"
                  name="Warnings"
                  stroke="#D97706"
                  strokeWidth={1.75}
                  fill="rgba(217,119,6,0.10)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </section>

        {/* Recent Immutable Events */}
        <section className="lg:col-span-5 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Recent audit events
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('audit')}
              className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
            >
              View all
            </button>
          </div>

          {auditLogs.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400 py-8 text-center">
              Actions you take—connecting apps, issuing keys, or running threat scans—appear here immutably.
            </p>
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {auditLogs.slice(0, 6).map((log) => (
                <li key={log.id} className="py-2.5 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                      {log.action}
                    </p>
                    <p className="text-xs text-slate-500 dark:text-slate-400 truncate mt-0.5">
                      {log.target} · {log.severity}
                    </p>
                  </div>
                  <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
                    {formatTimestamp(log.createdAt).split(',')[1]?.trim() || 'Now'}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      {/* Connected Endpoints Table */}
      <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
        <div className="px-6 py-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Active SSO endpoints
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              One-tap launch with live assertion preview or instant session revocation
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('apps')}
            className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
          >
            Browse catalog
          </button>
        </div>

        {connectedApps.length === 0 ? (
          <div className="px-6 py-10 text-center">
            <p className="text-sm text-slate-600 dark:text-slate-400 mb-3">
              No external applications connected yet.
            </p>
            <button
              type="button"
              onClick={onOpenConnectModal}
              className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 transition-colors cursor-pointer"
            >
              Connect your first app
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="px-6 py-2.5 font-medium">Application</th>
                  <th className="px-4 py-2.5 font-medium">Protocol</th>
                  <th className="px-4 py-2.5 font-medium">Scopes</th>
                  <th className="px-4 py-2.5 font-medium">Last sync</th>
                  <th className="px-6 py-2.5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {connectedApps.slice(0, 8).map((app) => (
                  <tr key={app.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors">
                    <td className="px-6 py-3 font-medium text-slate-900 dark:text-white whitespace-nowrap">
                      {app.name}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {app.protocol}
                    </td>
                    <td className="px-4 py-3 text-slate-600 dark:text-slate-400 tabular-nums whitespace-nowrap">
                      {app.scopes.length} scope(s)
                    </td>
                    <td className="px-4 py-3 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {formatTimestamp(app.lastSyncAt)}
                    </td>
                    <td className="px-6 py-3 text-right whitespace-nowrap space-x-3">
                      <button
                        type="button"
                        onClick={() => onLaunchApp(app)}
                        className="inline-flex items-center gap-1 font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                      >
                        Launch
                        <ArrowUpRight className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => onRevokeApp(app)}
                        className="font-medium text-red-700 dark:text-red-400 hover:underline cursor-pointer"
                      >
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {openThreats.length > 0 && (
        <section className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-4 rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/30">
          <div className="flex items-start gap-3">
            <ShieldAlert className="h-5 w-5 text-amber-700 dark:text-amber-400 shrink-0 mt-0.5" />
            <div>
              <p className="text-sm font-semibold text-amber-900 dark:text-amber-200">
                {openThreats.length} open security alert(s) require review
              </p>
              <p className="text-xs text-amber-800 dark:text-amber-300 mt-0.5">
                Inspect AI-analyzed threat indicators and block suspicious endpoints in one click.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('threats')}
            className="px-3.5 py-2 text-xs font-medium rounded-lg bg-amber-800 text-white hover:bg-amber-900 transition-colors cursor-pointer shrink-0 whitespace-nowrap"
          >
            Review alerts
          </button>
        </section>
      )}
    </div>
  );
}
