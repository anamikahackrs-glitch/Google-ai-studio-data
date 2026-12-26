import { useEffect, useState } from 'react';
import { ShieldAlert, Ban, CheckCircle2, Send, Upload, FileText } from 'lucide-react';
import { authFetch } from '../lib/apiClient';
import { formatTimestamp } from '../lib/firestoreStore';
import type { SecurityPolicy, ThreatAlert, ThreatAnalysisResponse } from '../types/keystone';

interface ThreatsViewProps {
  threats: ThreatAlert[];
  policy: SecurityPolicy;
  contextSummary: string;
  onCreateThreat: (alert: Omit<ThreatAlert, 'id' | 'ownerId' | 'createdAt' | 'updatedAt'>) => Promise<void>;
  onUpdateThreatStatus: (threat: ThreatAlert, status: ThreatAlert['status']) => Promise<void>;
}

const SAMPLE_EVENTS = [
  {
    label: 'Credential stuffing spike',
    indicator: '198.51.100.44',
    text: '42 failed OIDC login attempts in 90 seconds from IP 198.51.100.44 targeting admin@example.com with rotating headless user-agents.',
  },
  {
    label: 'Impossible travel login',
    indicator: '203.0.113.89',
    text: 'Session token issued in Tokyo, JP at 14:02 UTC followed by SAML assertion request from Frankfurt, DE at 14:08 UTC using same user subject.',
  },
  {
    label: 'Unusual wildcard API usage',
    indicator: 'ks_live_7fa2...',
    text: 'API key ks_live_7fa2 triggered 9,400 audit:read requests from a previously unseen cloud ASN outside configured CIDR range.',
  },
];

export function ThreatsView({
  threats,
  policy,
  contextSummary,
  onCreateThreat,
  onUpdateThreatStatus,
}: ThreatsViewProps) {
  const [subTab, setSubTab] = useState<'scanner' | 'advisor' | 'docs'>('scanner');

  // Threat scanner state
  const [eventText, setEventText] = useState('');
  const [indicator, setIndicator] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<ThreatAnalysisResponse | null>(null);

  // Advisor chat state
  const [messages, setMessages] = useState<{ role: 'user' | 'assistant'; content: string }[]>([
    {
      role: 'assistant',
      content:
        'Ask me how to harden SAML 2.0/OIDC integrations, rotate API keys without downtime, configure RBAC permissions, or prepare for SOC 2 and HIPAA reviews.',
    },
  ]);
  const [chatInput, setChatInput] = useState('');
  const [chatBusy, setChatBusy] = useState(false);
  const [chatError, setChatError] = useState<string | null>(null);

  // Document analyzer state
  const [docFile, setDocFile] = useState<File | null>(null);
  const [docQuestion, setDocQuestion] = useState('Summarize compliance obligations, encryption standards, and gaps.');
  const [docResult, setDocResult] = useState<string | null>(null);
  const [docError, setDocError] = useState<string | null>(null);
  const [docBusy, setDocBusy] = useState(false);

  // Deterministic anomaly scoring + webhook / email alert state
  const [anomalyOut, setAnomalyOut] = useState<{ score: number; level: string; autoBlock: boolean; reasons: string[]; travelSpeedKmh: number | null } | null>(null);
  const [webhookUrl, setWebhookUrl] = useState('');
  const [alertEmail, setAlertEmail] = useState('');
  const [emailRelayUrl, setEmailRelayUrl] = useState('');
  const [alertsEnabled, setAlertsEnabled] = useState(false);
  const [webhookOut, setWebhookOut] = useState<string | null>(null);

  useEffect(() => {
    authFetch('/api/threats/webhook-config')
      .then(async (r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!data) return;
        setWebhookUrl(data.url || '');
        setAlertEmail(data.alertEmail || '');
        setEmailRelayUrl(data.emailRelayUrl || '');
        setAlertsEnabled(Boolean(data.enabled));
      })
      .catch(() => undefined);
  }, []);

  const handleRunAnomalyScore = async () => {
    setScanError(null);
    const res = await fetch('/api/threats/score', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        lat: 50.1109,
        lon: 8.6821,
        prevLat: 35.6762,
        prevLon: 139.6503,
        minutesSinceLastLogin: 12,
        failedAttemptsLast5Min: 11,
        deviceFingerprint: 'fp_unknown_headless_91',
        knownDeviceFingerprints: ['fp_trusted_mac_01'],
        apiRequestsPerMinute: 480,
        baselineApiRequestsPerMinute: 50,
        newCountry: true,
        threshold: policy.threatAutoBlockThreshold,
      }),
    });
    const data = await res.json();
    if (res.ok) {
      setAnomalyOut(data);
    } else {
      setScanError(data.error || 'Anomaly scoring failed.');
    }
  };

  const handleTestWebhook = async () => {
    setWebhookOut('Sending signed HTTP POST...');
    try {
      const res = await fetch('/api/threats/webhook-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: webhookUrl,
          event: 'threat.high_risk_blocked',
          indicator: indicator.trim() || '198.51.100.44',
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setWebhookOut(`Blocked: ${data.error || 'Webhook test rejected.'}`);
        return;
      }
      if (data.dispatched) {
        setWebhookOut(`Delivered HTTP ${data.httpStatus} in ${data.latencyMs}ms · ${data.signatureHeader}`);
      } else {
        setWebhookOut(`Attempted (${data.httpStatus ?? 'no response'}, ${data.latencyMs}ms): ${data.error || 'Endpoint did not accept delivery.'} · ${data.signatureHeader}`);
      }
    } catch (err) {
      setWebhookOut(`Delivery error: ${err instanceof Error ? err.message : 'Request failed'}`);
    }
  };

  const handleSaveWebhookConfig = async () => {
    setWebhookOut('Saving persistent alert configuration...');
    try {
      const res = await authFetch('/api/threats/webhook-config', {
        method: 'POST',
        body: JSON.stringify({
          url: webhookUrl.trim(),
          alertEmail: alertEmail.trim(),
          emailRelayUrl: emailRelayUrl.trim(),
          enabled: alertsEnabled || Boolean(webhookUrl.trim() || alertEmail.trim()),
        }),
      });
      const data = await res.json();
      if (res.ok) {
        setAlertsEnabled(Boolean(data.enabled));
        setWebhookOut(`Saved persistent alert settings (enabled=${data.enabled}).`);
      } else {
        setWebhookOut(data.error || 'Unable to save alert configuration.');
      }
    } catch (err) {
      setWebhookOut(err instanceof Error ? err.message : 'Unable to save alert configuration.');
    }
  };

  const handleTestEmail = async () => {
    setWebhookOut('Sending test alert email...');
    try {
      const res = await authFetch('/api/threats/email-test', {
        method: 'POST',
        body: JSON.stringify({
          to: alertEmail.trim(),
          emailRelayUrl: emailRelayUrl.trim(),
        }),
      });
      const data = await res.json();
      if (data.delivered) {
        setWebhookOut(`Email delivered via ${data.provider} (HTTP ${data.httpStatus ?? 'ok'}).`);
      } else {
        setWebhookOut(`Email not sent (${data.provider}): ${data.error || 'Provider rejected request.'}`);
      }
    } catch (err) {
      setWebhookOut(err instanceof Error ? err.message : 'Email test request failed.');
    }
  };

  const handleAnalyzeThreat = async (e: React.FormEvent) => {
    e.preventDefault();
    if (eventText.trim().length < 5) return;
    setScanning(true);
    setScanError(null);
    setLastResult(null);
    try {
      const res = await fetch('/api/ai/threat-analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          eventText: eventText.trim(),
          source: 'ai_threat_scanner',
          indicator: indicator.trim() || 'manual-event',
          policyThreshold: policy.threatAutoBlockThreshold,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Threat analysis request failed.');
      }
      const parsed = data as ThreatAnalysisResponse;
      setLastResult(parsed);

      const severityOrder = { low: 1, medium: 2, high: 3, critical: 4 };
      const shouldAutoBlock =
        parsed.autoBlockRecommended &&
        severityOrder[parsed.severity] >= severityOrder[policy.threatAutoBlockThreshold];

      await onCreateThreat({
        title: parsed.title,
        severity: parsed.severity,
        source: 'AI Threat Engine',
        indicator: indicator.trim() || parsed.attackVector.slice(0, 64),
        verdict: parsed.verdict,
        summary: parsed.summary,
        recommendedAction: parsed.recommendedAction,
        status: shouldAutoBlock ? 'blocked' : 'open',
      });
      setEventText('');
      setIndicator('');
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Unable to reach AI threat analyzer.');
    } finally {
      setScanning(false);
    }
  };

  const handleSendChat = async (e: React.FormEvent) => {
    e.preventDefault();
    const text = chatInput.trim();
    if (!text) return;
    const nextHistory = [...messages, { role: 'user' as const, content: text }];
    setMessages(nextHistory);
    setChatInput('');
    setChatError(null);
    setChatBusy(true);
    try {
      const res = await fetch('/api/ai/security-chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          messages: nextHistory.slice(-12),
          contextSummary,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Advisor request failed.');
      setMessages([...nextHistory, { role: 'assistant', content: data.reply }]);
    } catch (err) {
      setChatError(err instanceof Error ? err.message : 'Security advisor failed.');
    } finally {
      setChatBusy(false);
    }
  };

  const handleAnalyzeDocument = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!docFile) return;
    if (docFile.size > 6 * 1024 * 1024) {
      setDocError('Please upload a file smaller than 6 MB.');
      return;
    }
    setDocBusy(true);
    setDocError(null);
    setDocResult(null);
    try {
      const base64Data = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
          const raw = String(reader.result || '');
          const comma = raw.indexOf(',');
          resolve(comma >= 0 ? raw.slice(comma + 1) : raw);
        };
        reader.onerror = () => reject(new Error('Failed to read file.'));
        reader.readAsDataURL(docFile);
      });

      const res = await fetch('/api/ai/doc-analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fileName: docFile.name,
          mimeType: docFile.type || 'text/plain',
          base64Data,
          question: docQuestion,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Document analysis failed.');
      setDocResult(data.analysis);
    } catch (err) {
      setDocError(err instanceof Error ? err.message : 'Document review failed.');
    } finally {
      setDocBusy(false);
    }
  };

  const severityColor = (sev: ThreatAlert['severity']) => {
    if (sev === 'critical') return 'text-red-700 dark:text-red-400';
    if (sev === 'high') return 'text-orange-700 dark:text-orange-400';
    if (sev === 'medium') return 'text-amber-700 dark:text-amber-400';
    return 'text-slate-600 dark:text-slate-400';
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            AI threat detection &amp; security analyst
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Automated server-side analysis of suspicious logins, API anomalies, and compliance documents. Auto-block threshold: {policy.threatAutoBlockThreshold}.
          </p>
        </div>
        <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800 shrink-0">
          {([
            { id: 'scanner', label: 'Threat scanner' },
            { id: 'advisor', label: 'Advisor chat' },
            { id: 'docs', label: 'Doc analysis' },
          ] as const).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setSubTab(t.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                subTab === t.id
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {subTab === 'scanner' && (
        <div className="space-y-6">
          <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Inspect login or API telemetry
              </h2>
              <div className="flex flex-wrap gap-2">
                {SAMPLE_EVENTS.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    onClick={() => {
                      setIndicator(sample.indicator);
                      setEventText(sample.text);
                    }}
                    className="text-xs text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                  >
                    {sample.label}
                  </button>
                ))}
              </div>
            </div>

            <form onSubmit={handleAnalyzeThreat} className="space-y-3">
              <input
                type="text"
                value={indicator}
                onChange={(e) => setIndicator(e.target.value)}
                placeholder="Indicator (IP address, key prefix, or email subject)"
                className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
              />
              <textarea
                required
                rows={4}
                value={eventText}
                onChange={(e) => setEventText(e.target.value)}
                placeholder="Paste authentication logs, HTTP headers, anomalous request counts, or suspicious session details..."
                className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
              />
              <button
                type="submit"
                disabled={scanning || eventText.trim().length < 5}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-60 cursor-pointer"
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                {scanning ? 'Analyzing event...' : 'Analyze with AI'}
              </button>
            </form>

            {scanError && (
              <div className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-4 py-3 text-xs text-red-800 dark:text-red-300">
                {scanError}
              </div>
            )}

            {lastResult && (
              <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 p-4 space-y-1.5 text-xs">
                <p className="font-semibold text-slate-900 dark:text-white">
                  {lastResult.title} · {lastResult.severity} · {lastResult.verdict}
                </p>
                <p className="text-slate-600 dark:text-slate-300 leading-relaxed">{lastResult.summary}</p>
                <p className="text-slate-800 dark:text-slate-200 pt-1">
                  Recommended action: {lastResult.recommendedAction}
                </p>
              </div>
            )}

            <div className="pt-4 border-t border-slate-100 dark:border-slate-800 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-xs font-semibold text-slate-900 dark:text-white">
                  Deterministic anomaly scorer &amp; signed webhook alerts
                </p>
                <button
                  type="button"
                  onClick={handleRunAnomalyScore}
                  className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
                >
                  Simulate impossible travel + spike
                </button>
              </div>
              {anomalyOut && (
                <div className="rounded-lg border border-amber-200 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/30 p-3 text-xs space-y-1">
                  <p className="font-semibold text-amber-950 dark:text-amber-200 font-mono tabular-nums">
                    Risk score: {anomalyOut.score}/100 · {anomalyOut.level.toUpperCase()} · Auto-block: {anomalyOut.autoBlock ? 'YES' : 'NO'}
                  </p>
                  <ul className="list-disc pl-4 text-amber-900 dark:text-amber-300">
                    {anomalyOut.reasons.map((r, i) => <li key={i}>{r}</li>)}
                  </ul>
                </div>
              )}
              <div className="space-y-2.5">
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="url"
                    value={webhookUrl}
                    onChange={(e) => setWebhookUrl(e.target.value)}
                    className="flex-1 px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-white"
                    placeholder="https://hooks.example.com/security"
                  />
                  <button
                    type="button"
                    onClick={handleTestWebhook}
                    className="px-3.5 py-2 text-xs font-medium rounded-lg bg-slate-900 dark:bg-white text-white dark:text-slate-900 cursor-pointer whitespace-nowrap"
                  >
                    Send test webhook
                  </button>
                </div>
                <div className="grid sm:grid-cols-2 gap-2">
                  <input
                    type="email"
                    value={alertEmail}
                    onChange={(e) => setAlertEmail(e.target.value)}
                    className="px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-white"
                    placeholder="Alert email (e.g. secops@domain.com)"
                  />
                  <input
                    type="url"
                    value={emailRelayUrl}
                    onChange={(e) => setEmailRelayUrl(e.target.value)}
                    className="px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-white"
                    placeholder="Optional HTTPS email relay URL (or set RESEND_API_KEY)"
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={alertsEnabled}
                      onChange={(e) => setAlertsEnabled(e.target.checked)}
                      className="rounded border-slate-300 dark:border-slate-700"
                    />
                    Auto-dispatch alerts &amp; weekly compliance reports
                  </label>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={handleTestEmail}
                      className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
                    >
                      Send test email
                    </button>
                    <button
                      type="button"
                      onClick={handleSaveWebhookConfig}
                      className="px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 cursor-pointer whitespace-nowrap"
                    >
                      Save alert settings
                    </button>
                  </div>
                </div>
              </div>
              {webhookOut && (
                <p className="text-[11px] font-mono text-slate-600 dark:text-slate-400 break-all">
                  {webhookOut}
                </p>
              )}
            </div>
          </section>

          {/* Persisted Threat Alerts */}
          <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Recorded threat alerts ({threats.length})
              </h2>
            </div>
            {threats.length === 0 ? (
              <p className="px-6 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
                No threat alerts recorded yet. Run an inspection above to evaluate suspicious activity.
              </p>
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {threats.map((t) => (
                  <li key={t.id} className="px-6 py-4 flex flex-col md:flex-row md:items-start justify-between gap-4">
                    <div className="space-y-1 min-w-0">
                      <p className="text-sm font-semibold text-slate-900 dark:text-white">
                        {t.title}
                      </p>
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        <span className={`font-medium capitalize ${severityColor(t.severity)}`}>
                          {t.severity}
                        </span>{' '}
                        · {t.verdict} · <span className="font-mono">{t.indicator}</span> · {t.status} ·{' '}
                        {formatTimestamp(t.createdAt)}
                      </p>
                      <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                        {t.summary}
                      </p>
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        Action: {t.recommendedAction}
                      </p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {t.status !== 'blocked' && (
                        <button
                          type="button"
                          onClick={() => onUpdateThreatStatus(t, 'blocked')}
                          className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-lg bg-red-700 text-white hover:bg-red-800 cursor-pointer"
                        >
                          <Ban className="h-3 w-3" />
                          Block
                        </button>
                      )}
                      {t.status !== 'dismissed' && (
                        <button
                          type="button"
                          onClick={() => onUpdateThreatStatus(t, 'dismissed')}
                          className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
                        >
                          <CheckCircle2 className="h-3 w-3" />
                          Dismiss
                        </button>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      )}

      {subTab === 'advisor' && (
        <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 flex flex-col h-[520px] overflow-hidden">
          <div className="flex-1 overflow-y-auto p-6 space-y-4">
            {messages.map((m, i) => (
              <div
                key={i}
                className={`max-w-2xl rounded-xl px-4 py-3 text-sm leading-relaxed whitespace-pre-wrap ${
                  m.role === 'user'
                    ? 'ml-auto bg-blue-700 text-white'
                    : 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-slate-100'
                }`}
              >
                {m.content}
              </div>
            ))}
            {chatBusy && (
              <p className="text-xs text-slate-500">Drafting security guidance...</p>
            )}
            {chatError && (
              <p className="text-xs text-red-700 dark:text-red-400">{chatError}</p>
            )}
          </div>
          <form onSubmit={handleSendChat} className="p-4 border-t border-slate-200 dark:border-slate-800 flex gap-2">
            <input
              type="text"
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
              placeholder="Ask about SAML 2.0, OIDC, API rotation, SOC 2 controls..."
              className="flex-1 px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
            />
            <button
              type="submit"
              disabled={chatBusy || !chatInput.trim()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-60 cursor-pointer"
            >
              <Send className="h-3.5 w-3.5" />
              Send
            </button>
          </form>
        </section>
      )}

      {subTab === 'docs' && (
        <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-4">
          <div className="flex items-center gap-2">
            <FileText className="h-4 w-4 text-blue-700 dark:text-blue-400" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Analyze security policies &amp; compliance documents
            </h2>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Upload a PDF, DOCX, XLSX, PPTX, TXT, CSV, or JSON document (up to 6 MB) to extract security obligations and gaps.
          </p>
          <form onSubmit={handleAnalyzeDocument} className="space-y-3">
            <label className="flex items-center justify-center gap-2 border border-dashed border-slate-300 dark:border-slate-700 rounded-lg p-6 text-xs text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer">
              <Upload className="h-4 w-4" />
              <span>{docFile ? `${docFile.name} (${Math.round(docFile.size / 1024)} KB)` : 'Select policy or audit file'}</span>
              <input
                type="file"
                className="hidden"
                accept=".pdf,.docx,.xlsx,.pptx,.txt,.csv,.json,.md"
                onChange={(e) => setDocFile(e.target.files?.[0] || null)}
              />
            </label>
            <input
              type="text"
              value={docQuestion}
              onChange={(e) => setDocQuestion(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
            />
            <button
              type="submit"
              disabled={docBusy || !docFile}
              className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-60 cursor-pointer"
            >
              {docBusy ? 'Analyzing document...' : 'Analyze file'}
            </button>
          </form>
          {docError && <p className="text-xs text-red-700 dark:text-red-400">{docError}</p>}
          {docResult && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-4 text-xs text-slate-800 dark:text-slate-200 leading-relaxed whitespace-pre-wrap">
              {docResult}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
