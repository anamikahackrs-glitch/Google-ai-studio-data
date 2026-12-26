import { useEffect, useMemo, useState } from 'react';
import { Download, FileCheck2, ShieldAlert, Search, Link2, CalendarClock } from 'lucide-react';
import { formatTimestamp } from '../lib/firestoreStore';
import { authFetch } from '../lib/apiClient';
import { buildAuditHashChain, verifyAuditHashChain } from '../crypto/engine';
import { buildWeeklyComplianceReport, evaluateComplianceControls } from '../compliance/governance';
import type {
  ApiKeyRecord,
  AuditCategory,
  AuditLog,
  ComplianceAuditResponse,
  ConnectedApp,
  NavSection,
  SecurityPolicy,
  SessionRecord,
  ThreatAlert,
  VulnFinding,
} from '../types/keystone';

interface ComplianceViewProps {
  mode: 'compliance' | 'audit';
  apps: ConnectedApp[];
  apiKeys: ApiKeyRecord[];
  sessions: SessionRecord[];
  threats: ThreatAlert[];
  auditLogs: AuditLog[];
  policy: SecurityPolicy;
  passkeyCount: number;
  vaultItemCount: number;
  onNavigate: (section: NavSection) => void;
  onExportLogged: (reportType: string) => Promise<void>;
}

function downloadBlob(content: string, fileName: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  a.click();
  URL.revokeObjectURL(url);
}

export function ComplianceAuditView({
  mode,
  apps,
  apiKeys,
  sessions,
  threats,
  auditLogs,
  policy,
  passkeyCount,
  vaultItemCount,
  onNavigate,
  onExportLogged,
}: ComplianceViewProps) {
  const [auditSearch, setAuditSearch] = useState('');
  const [catFilter, setCatFilter] = useState<'all' | AuditCategory>('all');
  const [aiAudit, setAiAudit] = useState<ComplianceAuditResponse | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [runningAi, setRunningAi] = useState(false);
  const [chainStatus, setChainStatus] = useState<{
    valid: boolean;
    checked: number;
    headHash: string;
  } | null>(null);
  const [scheduledReports, setScheduledReports] = useState<
    { id: string; generatedAt: string; signature: string; report: { summary: { controlsPassed: number; controlsTotal: number; auditEventCount: number } } }[]
  >([]);
  const [scheduleLabel, setScheduleLabel] = useState('weekly (every 7 days)');
  const [runningWeekly, setRunningWeekly] = useState(false);
  const [readinessItems, setReadinessItems] = useState<
    {
      id: string;
      label: string;
      status: 'ready' | 'local' | 'optional' | 'error';
      detail: string;
      links?: { label: string; href: string }[];
    }[]
  >([]);

  useEffect(() => {
    if (mode !== 'compliance') return;
    authFetch('/api/compliance/reports')
      .then(async (r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data?.reports) {
          setScheduledReports(data.reports);
          if (data.schedule) setScheduleLabel(data.schedule);
        }
      })
      .catch(() => undefined);
    authFetch('/api/readiness')
      .then(async (r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (Array.isArray(data?.items)) {
          setReadinessItems(data.items);
        }
      })
      .catch(() => undefined);
  }, [mode]);

  const handleRunWeeklyReportNow = async () => {
    setRunningWeekly(true);
    try {
      const res = await authFetch('/api/compliance/reports/run-now', {
        method: 'POST',
        body: JSON.stringify({
          policy,
          passkeyCount,
          wildcardKeyCount: wildcardKeys.length,
          nonExpiringKeyCount: nonExpiringKeys.length,
          httpEndpointCount: httpApps.length,
        }),
      });
      const data = await res.json();
      if (res.ok && data.entry) {
        setScheduledReports((prev) => [data.entry, ...prev].slice(0, 12));
        await onExportLogged('Scheduled Weekly Compliance Report');
      }
    } finally {
      setRunningWeekly(false);
    }
  };

  const activeKeys = useMemo(() => apiKeys.filter((k) => k.status === 'active'), [apiKeys]);
  const nonExpiringKeys = useMemo(() => activeKeys.filter((k) => !k.expiresAt), [activeKeys]);
  const wildcardKeys = useMemo(() => activeKeys.filter((k) => k.scopes.includes('*')), [activeKeys]);
  const httpApps = useMemo(
    () => apps.filter((a) => a.status === 'connected' && a.endpointUrl.startsWith('http://')),
    [apps]
  );
  const openThreats = useMemo(() => threats.filter((t) => t.status === 'open'), [threats]);

  const mappedControls = useMemo(
    () =>
      evaluateComplianceControls({
        policy,
        passkeyCount,
        wildcardKeyCount: wildcardKeys.length,
        nonExpiringKeyCount: nonExpiringKeys.length,
        httpEndpointCount: httpApps.length,
        auditLogCount: auditLogs.length,
        auditChainValid: chainStatus?.valid ?? auditLogs.length > 0,
      }),
    [policy, passkeyCount, wildcardKeys.length, nonExpiringKeys.length, httpApps.length, auditLogs.length, chainStatus]
  );

  const handleVerifyHashChain = async () => {
    const canonical = [...auditLogs].reverse().map((l) => ({
      id: l.id,
      action: l.action,
      actorEmail: l.actorEmail,
      target: l.target,
      timestamp: formatTimestamp(l.createdAt),
    }));
    const chained = await buildAuditHashChain(canonical);
    const verified = await verifyAuditHashChain(chained);
    setChainStatus({
      valid: verified.valid,
      checked: verified.checked,
      headHash: verified.headHash,
    });
  };

  // Deterministic live vulnerability & posture findings
  const findings = useMemo<VulnFinding[]>(() => {
    const list: VulnFinding[] = [];
    if (!policy.mfaMandatory) {
      list.push({
        id: 'mfa-off',
        title: 'Mandatory MFA is disabled',
        severity: 'critical',
        detail: 'Enterprise SSO policies should mandate MFA for all login sessions.',
        remediationTarget: 'policies',
        remediationLabel: 'Enable MFA',
      });
    }
    if (passkeyCount === 0) {
      list.push({
        id: 'no-passkey',
        title: 'No WebAuthn passkeys enrolled',
        severity: 'medium',
        detail: 'Enroll a hardware biometric passkey or trusted-device authenticator.',
        remediationTarget: 'sessions',
        remediationLabel: 'Enroll passkey',
      });
    }
    if (wildcardKeys.length > 0) {
      list.push({
        id: 'wildcard-keys',
        title: `${wildcardKeys.length} active API key(s) use wildcard (*) scope`,
        severity: 'high',
        detail: 'Replace wildcard scopes with least-privilege permissions for production integrations.',
        remediationTarget: 'keys',
        remediationLabel: 'Review keys',
      });
    }
    if (nonExpiringKeys.length > 0) {
      list.push({
        id: 'non-expiring-keys',
        title: `${nonExpiringKeys.length} active API key(s) never expire`,
        severity: 'medium',
        detail: 'SOC 2 favors scheduled rotation (30–90 days) for all active credentials.',
        remediationTarget: 'keys',
        remediationLabel: 'Rotate keys',
      });
    }
    if (httpApps.length > 0) {
      list.push({
        id: 'http-endpoints',
        title: `${httpApps.length} connected app(s) use unencrypted HTTP`,
        severity: 'high',
        detail: 'Enforce HTTPS / TLS 1.3 endpoints for every external SSO target.',
        remediationTarget: 'apps',
        remediationLabel: 'Inspect apps',
      });
    }
    if (openThreats.length > 0) {
      list.push({
        id: 'open-threats',
        title: `${openThreats.length} unaddressed threat alert(s)`,
        severity: 'high',
        detail: 'Review open AI threat detections and block or dismiss each indicator.',
        remediationTarget: 'threats',
        remediationLabel: 'Open alerts',
      });
    }
    if (!policy.hipaaEnforced) {
      list.push({
        id: 'hipaa-off',
        title: 'HIPAA safeguard profile is inactive',
        severity: 'low',
        detail: 'Enable HIPAA enforcement if handling protected health information.',
        remediationTarget: 'policies',
        remediationLabel: 'Update policy',
      });
    }
    return list;
  }, [policy, passkeyCount, wildcardKeys, nonExpiringKeys, httpApps, openThreats]);

  const controlChecklist = [
    { label: 'MFA enforced', pass: policy.mfaMandatory },
    { label: 'Passkey enrolled', pass: passkeyCount > 0 },
    { label: 'Zero-knowledge AES-256 vault', pass: policy.zeroKnowledgeRequired },
    { label: 'Encrypted offline cache', pass: policy.offlineCacheEncrypted },
    { label: 'SOC 2 controls enabled', pass: policy.soc2Enforced },
    { label: 'GDPR controls enabled', pass: policy.gdprEnforced },
    { label: 'CCPA controls enabled', pass: policy.ccpaEnforced },
    { label: 'HIPAA controls enabled', pass: policy.hipaaEnforced },
    { label: 'No wildcard production keys', pass: wildcardKeys.length === 0 },
    { label: 'All endpoints use HTTPS', pass: httpApps.length === 0 },
  ];

  const passedCount = controlChecklist.filter((c) => c.pass).length;

  const handleExportCsv = async () => {
    const header = ['Timestamp', 'Action', 'Category', 'Severity', 'Actor', 'Target', 'Details'];
    const escape = (v: string) => `"${String(v).replace(/"/g, '""')}"`;
    const rows = auditLogs.map((l) =>
      [
        formatTimestamp(l.createdAt),
        l.action,
        l.category,
        l.severity,
        l.actorEmail,
        l.target,
        l.details,
      ]
        .map(escape)
        .join(',')
    );
    downloadBlob([header.join(','), ...rows].join('\n'), 'keystone-weekly-audit.csv', 'text/csv');
    await onExportLogged('Weekly Audit CSV');
  };

  const handleExportJson = async () => {
    const chained = await buildAuditHashChain(
      [...auditLogs].reverse().map((l) => ({
        id: l.id,
        action: l.action,
        actorEmail: l.actorEmail,
        target: l.target,
        timestamp: formatTimestamp(l.createdAt),
      }))
    );
    const verified = await verifyAuditHashChain(chained);
    const report = buildWeeklyComplianceReport({
      workspaceEmail: auditLogs[0]?.actorEmail || 'workspace-owner',
      policy,
      controls: mappedControls,
      auditHeadHash: verified.headHash,
      auditEventCount: auditLogs.length,
    });
    downloadBlob(JSON.stringify({ ...report, chainedAuditSample: chained.slice(-25) }, null, 2), 'keystone-compliance-report.json', 'application/json');
    await onExportLogged('Weekly Compliance Report JSON');
  };

  const handleRunAiCompliance = async () => {
    setRunningAi(true);
    setAiError(null);
    try {
      const res = await fetch('/api/ai/compliance-audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          policies: policy,
          stats: {
            connectedApps: apps.filter((a) => a.status === 'connected').length,
            activeApiKeys: activeKeys.length,
            nonExpiringKeys: nonExpiringKeys.length,
            wildcardKeys: wildcardKeys.length,
            activeSessions: sessions.filter((s) => s.status === 'active').length,
            passkeyCount,
            vaultItemCount,
            openThreats: openThreats.length,
            auditEventsCount: auditLogs.length,
          },
          findings: findings.map((f) => `[${f.severity}] ${f.title}`),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'AI compliance audit failed.');
      setAiAudit(data as ComplianceAuditResponse);
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Unable to generate AI compliance audit.');
    } finally {
      setRunningAi(false);
    }
  };

  const filteredLogs = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    return auditLogs.filter((l) => {
      if (catFilter !== 'all' && l.category !== catFilter) return false;
      if (!q) return true;
      return (
        l.action.toLowerCase().includes(q) ||
        l.target.toLowerCase().includes(q) ||
        l.actorEmail.toLowerCase().includes(q) ||
        l.details.toLowerCase().includes(q)
      );
    });
  }, [auditLogs, auditSearch, catFilter]);

  if (mode === 'audit') {
    return (
      <div className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div>
            <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
              Immutable audit logs
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
              Append-only activity trail enforced at the database layer. Records cannot be altered or deleted.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleVerifyHashChain}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
            >
              <Link2 className="h-3.5 w-3.5" />
              Verify hash chain
            </button>
            <button
              type="button"
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" />
              Export CSV
            </button>
            <button
              type="button"
              onClick={handleExportJson}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 cursor-pointer whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" />
              Export JSON
            </button>
          </div>
        </div>

        {chainStatus && (
          <div className="rounded-lg border border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/30 px-4 py-3 text-xs text-emerald-900 dark:text-emerald-200 font-mono break-all">
            Chain {chainStatus.valid ? 'VERIFIED' : 'MISMATCH'} · {chainStatus.checked} link(s) checked · head SHA-256: {chainStatus.headHash.slice(0, 32)}…
          </div>
        )}

        <div className="flex flex-col sm:flex-row sm:items-center gap-3">
          <div className="relative flex-1 max-w-sm">
            <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={auditSearch}
              onChange={(e) => setAuditSearch(e.target.value)}
              placeholder="Search action, target, actor..."
              className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
            />
          </div>
          <select
            value={catFilter}
            onChange={(e) => setCatFilter(e.target.value as 'all' | AuditCategory)}
            className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
          >
            <option value="all">All categories</option>
            <option value="auth">Authentication</option>
            <option value="apps">Apps</option>
            <option value="api_keys">API keys</option>
            <option value="sessions">Sessions</option>
            <option value="vault">Vault</option>
            <option value="policies">Policies</option>
            <option value="rbac">RBAC</option>
            <option value="threats">Threats</option>
            <option value="compliance">Compliance</option>
          </select>
        </div>

        <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
          {filteredLogs.length === 0 ? (
            <p className="px-6 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
              No matching audit events found.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                  <tr>
                    <th className="px-6 py-2.5 font-medium">Time</th>
                    <th className="px-4 py-2.5 font-medium">Action</th>
                    <th className="px-4 py-2.5 font-medium">Category</th>
                    <th className="px-4 py-2.5 font-medium">Severity</th>
                    <th className="px-4 py-2.5 font-medium">Target</th>
                    <th className="px-6 py-2.5 font-medium">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {filteredLogs.map((l) => (
                    <tr key={l.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                      <td className="px-6 py-3 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {formatTimestamp(l.createdAt)}
                      </td>
                      <td className="px-4 py-3 font-medium text-slate-900 dark:text-white whitespace-nowrap">
                        {l.action}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap">
                        {l.category}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span
                          className={
                            l.severity === 'critical'
                              ? 'text-red-700 dark:text-red-400 font-medium'
                              : l.severity === 'warning'
                              ? 'text-amber-700 dark:text-amber-400 font-medium'
                              : 'text-slate-600 dark:text-slate-400'
                          }
                        >
                          {l.severity}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {l.target}
                      </td>
                      <td className="px-6 py-3 text-slate-500 dark:text-slate-400 max-w-xs truncate">
                        {l.details}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Compliance &amp; vulnerability posture
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Live checks computed strictly from your active policies, encryption settings, API keys, and connected endpoints.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={runningWeekly}
            onClick={handleRunWeeklyReportNow}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-60 cursor-pointer whitespace-nowrap"
          >
            <CalendarClock className="h-3.5 w-3.5" />
            {runningWeekly ? 'Generating...' : 'Run weekly report now'}
          </button>
          <button
            type="button"
            disabled={runningAi}
            onClick={handleRunAiCompliance}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-60 cursor-pointer whitespace-nowrap"
          >
            <FileCheck2 className="h-3.5 w-3.5" />
            {runningAi ? 'Auditing...' : 'Run AI compliance review'}
          </button>
          <button
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            Export report
          </button>
        </div>
      </div>

      {/* Production & OAuth Verification Readiness */}
      {readinessItems.length > 0 && (
        <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Production &amp; OAuth verification readiness
            </h2>
            <span className="text-xs font-mono text-slate-500">
              {readinessItems.filter((i) => i.status === 'ready').length}/{readinessItems.length} external-ready
            </span>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-slate-800">
            {readinessItems.map((item) => (
              <div key={item.id} className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                <div className="space-y-0.5 min-w-0">
                  <p className="font-medium text-slate-900 dark:text-white">{item.label}</p>
                  <p className="text-slate-500 dark:text-slate-400 break-words">{item.detail}</p>
                  {item.links && item.links.length > 0 && (
                    <div className="flex flex-wrap gap-3 pt-0.5">
                      {item.links.map((link) => (
                        <a
                          key={link.href}
                          href={link.href}
                          target="_blank"
                          rel="noreferrer"
                          className="font-mono text-blue-700 dark:text-blue-400 hover:underline"
                        >
                          {link.label}
                        </a>
                      ))}
                    </div>
                  )}
                </div>
                <span
                  className={`font-mono uppercase text-[11px] font-semibold shrink-0 ${
                    item.status === 'ready'
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : item.status === 'error'
                      ? 'text-red-700 dark:text-red-400'
                      : 'text-amber-700 dark:text-amber-400'
                  }`}
                >
                  {item.status}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Scheduled Weekly Reports */}
      <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Automated weekly compliance reports
          </h2>
          <span className="text-xs font-mono text-slate-500">Schedule: {scheduleLabel}</span>
        </div>
        {scheduledReports.length === 0 ? (
          <p className="text-xs text-slate-500">
            Signed reports generated by the server scheduler will appear here once loaded.
          </p>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800">
            {scheduledReports.slice(0, 5).map((r) => (
              <div key={r.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="space-y-0.5">
                  <p className="font-mono text-slate-900 dark:text-white">{r.id} · {formatTimestamp(r.generatedAt)}</p>
                  <p className="text-[11px] font-mono text-slate-500 break-all">
                    HMAC: {r.signature.slice(0, 32)}…
                  </p>
                </div>
                <span className="font-mono font-medium text-emerald-700 dark:text-emerald-400">
                  {r.report.summary.controlsPassed}/{r.report.summary.controlsTotal} passed
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Deterministic Controls Checklist */}
      <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-4">
        <div className="flex items-baseline justify-between gap-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Baseline control checklist
          </h2>
          <span className="font-mono tabular-nums text-xs font-semibold text-slate-700 dark:text-slate-300">
            {passedCount} / {controlChecklist.length} passing
          </span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 text-xs">
          {controlChecklist.map((c) => (
            <div
              key={c.label}
              className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60"
            >
              <p className="font-medium text-slate-900 dark:text-white">{c.label}</p>
              <p
                className={`mt-1 font-mono ${
                  c.pass ? 'text-emerald-700 dark:text-emerald-400' : 'text-amber-700 dark:text-amber-400'
                }`}
              >
                {c.pass ? 'Pass' : 'Attention'}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* Mapped Framework Control Matrix */}
      <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-baseline justify-between gap-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Regulatory control mapping
          </h2>
          <span className="font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
            {mappedControls.filter((c) => c.status === 'pass').length} / {mappedControls.length} passing
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="px-6 py-2.5 font-medium">Framework</th>
                <th className="px-4 py-2.5 font-medium">Control</th>
                <th className="px-4 py-2.5 font-medium">Requirement</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-6 py-2.5 font-medium">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {mappedControls.map((ctrl) => (
                <tr key={`${ctrl.framework}-${ctrl.controlId}`} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                  <td className="px-6 py-3 font-medium text-slate-900 dark:text-white whitespace-nowrap">
                    {ctrl.framework}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {ctrl.controlId}
                  </td>
                  <td className="px-4 py-3 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {ctrl.title}
                  </td>
                  <td className="px-4 py-3 font-mono whitespace-nowrap">
                    <span
                      className={
                        ctrl.status === 'pass'
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-amber-700 dark:text-amber-400'
                      }
                    >
                      {ctrl.status === 'pass' ? 'Pass' : 'Attention'}
                    </span>
                  </td>
                  <td className="px-6 py-3 text-slate-500 dark:text-slate-400 font-mono">
                    {ctrl.evidence}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Automated Vulnerability Assessment Findings */}
      <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-amber-600 dark:text-amber-400" />
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Vulnerability assessment findings ({findings.length})
          </h2>
        </div>
        {findings.length === 0 ? (
          <p className="px-6 py-8 text-xs text-emerald-700 dark:text-emerald-400">
            No posture gaps detected across active policies, API keys, endpoints, or threat alerts.
          </p>
        ) : (
          <ul className="divide-y divide-slate-100 dark:divide-slate-800">
            {findings.map((f) => (
              <li key={f.id} className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <p className="text-sm font-medium text-slate-900 dark:text-white">
                    {f.title}
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    <span className="capitalize font-medium text-amber-700 dark:text-amber-400">
                      {f.severity}
                    </span>{' '}
                    · {f.detail}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate(f.remediationTarget)}
                  className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer shrink-0"
                >
                  {f.remediationLabel}
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      {aiError && (
        <div className="rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/30 px-4 py-3 text-xs text-red-800 dark:text-red-300">
          {aiError}
        </div>
      )}

      {aiAudit && (
        <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-5">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Executive compliance review
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed mt-1">
              {aiAudit.overallSummary}
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800">
              <p className="font-semibold text-slate-900 dark:text-white mb-1">SOC 2 Type II</p>
              <p className="text-slate-600 dark:text-slate-400 leading-relaxed">{aiAudit.frameworks.soc2}</p>
            </div>
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800">
              <p className="font-semibold text-slate-900 dark:text-white mb-1">GDPR</p>
              <p className="text-slate-600 dark:text-slate-400 leading-relaxed">{aiAudit.frameworks.gdpr}</p>
            </div>
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800">
              <p className="font-semibold text-slate-900 dark:text-white mb-1">HIPAA</p>
              <p className="text-slate-600 dark:text-slate-400 leading-relaxed">{aiAudit.frameworks.hipaa}</p>
            </div>
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800">
              <p className="font-semibold text-slate-900 dark:text-white mb-1">CCPA</p>
              <p className="text-slate-600 dark:text-slate-400 leading-relaxed">{aiAudit.frameworks.ccpa}</p>
            </div>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <p className="font-semibold text-slate-900 dark:text-white mb-2">Top risks</p>
              <ul className="space-y-1 text-slate-600 dark:text-slate-400 list-disc pl-4">
                {aiAudit.topRisks.map((r, i) => <li key={i}>{r}</li>)}
              </ul>
            </div>
            <div>
              <p className="font-semibold text-slate-900 dark:text-white mb-2">Remediation plan</p>
              <ul className="space-y-1 text-slate-600 dark:text-slate-400 list-disc pl-4">
                {aiAudit.remediationPlan.map((r, i) => <li key={i}>{r}</li>)}
              </ul>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
