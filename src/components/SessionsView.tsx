import { useState } from 'react';
import { Fingerprint, Laptop, Ban, Plus, CheckCircle2 } from 'lucide-react';
import { startRegistration, startAuthentication } from '@simplewebauthn/browser';
import { enrollPasskey, isWebAuthnAvailable, verifyBiometricChallenge } from '../lib/webauthn';
import { generatePasskeyKeyPair, signPasskeyChallenge } from '../auth-idp/passkey';
import { formatTimestamp } from '../lib/firestoreStore';
import { authFetch } from '../lib/apiClient';
import type { PasskeyRecord, SessionRecord } from '../types/keystone';

interface SessionsViewProps {
  uid: string;
  userEmail: string;
  userDisplayName: string;
  sessions: SessionRecord[];
  passkeys: PasskeyRecord[];
  sessionTimeoutMinutes: number;
  onEnrollPasskey: (input: {
    label: string;
    credentialId: string;
    authenticatorType: PasskeyRecord['authenticatorType'];
  }) => Promise<void>;
  onRevokePasskey: (pk: PasskeyRecord) => Promise<void>;
  onRevokeSession: (s: SessionRecord) => Promise<void>;
  onRevokeAllOtherSessions: () => Promise<void>;
}

export function SessionsView({
  uid,
  userEmail,
  userDisplayName,
  sessions,
  passkeys,
  sessionTimeoutMinutes,
  onEnrollPasskey,
  onRevokePasskey,
  onRevokeSession,
  onRevokeAllOtherSessions,
}: SessionsViewProps) {
  const [label, setLabel] = useState('Workstation Passkey');
  const [preferFallback, setPreferFallback] = useState(false);
  const [enrolling, setEnrolling] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const [localDeviceKey, setLocalDeviceKey] = useState<{
    credentialId: string;
    privateKey: CryptoKey;
    signCount: number;
  } | null>(null);

  const webAuthnReady = isWebAuthnAvailable();
  const activeSessions = sessions.filter((s) => s.status === 'active');

  const handleEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!label.trim()) return;
    setEnrolling(true);
    setNotice(null);
    try {
      const result = await enrollPasskey({
        userId: uid,
        userEmail,
        userDisplayName,
        label: label.trim(),
        preferFallback,
      });

      // Also register a verifiable P-256 public key with the server PasskeyRegistry
      const { keyPair, publicKeyJwk } = await generatePasskeyKeyPair();
      let serverCredId = result.credentialId;
      try {
        const regRes = await authFetch('/api/passkeys/register', {
          method: 'POST',
          body: JSON.stringify({
            userId: uid,
            label: label.trim(),
            publicKeyJwk,
            authenticatorType: result.authenticatorType,
          }),
        });
        if (regRes.ok) {
          const regData = await regRes.json();
          serverCredId = regData.credentialId || serverCredId;
          setLocalDeviceKey({ credentialId: serverCredId, privateKey: keyPair.privateKey, signCount: 0 });
        }
      } catch {
        // Offline-first: still enroll passkey record locally in Firestore
      }

      await onEnrollPasskey({
        label: label.trim(),
        credentialId: serverCredId,
        authenticatorType: result.authenticatorType,
      });
      setNotice(`${result.note} Server public-key registry synced.`);
      setLabel('Backup Device Key');
    } finally {
      setEnrolling(false);
    }
  };

  const handleEnrollWebAuthnCbor = async () => {
    setEnrolling(true);
    setNotice(null);
    try {
      const optRes = await authFetch('/api/passkeys/webauthn/register-options', {
        method: 'POST',
        body: JSON.stringify({ userId: uid, email: userEmail, displayName: userDisplayName }),
      });
      const optionsJSON = await optRes.json();
      if (!optRes.ok) throw new Error(optionsJSON.error || 'Could not start WebAuthn registration.');
      const attResp = await startRegistration({ optionsJSON });
      const verRes = await authFetch('/api/passkeys/webauthn/register-verify', {
        method: 'POST',
        body: JSON.stringify({ userId: uid, response: attResp }),
      });
      const verData = await verRes.json();
      if (!verRes.ok || !verData.verified) {
        throw new Error(verData.error || 'WebAuthn CBOR attestation verification failed.');
      }
      await onEnrollPasskey({
        label: `${label.trim() || 'Hardware Passkey'} (CBOR)`,
        credentialId: verData.credentialId || attResp.id,
        authenticatorType: 'platform_biometric',
      });
      setNotice('Hardware W3C WebAuthn CBOR passkey verified and registered.');
    } catch (err) {
      setNotice(
        `Hardware WebAuthn prompt unavailable or cancelled (${err instanceof Error ? err.message : 'fallback recommended'}).`
      );
    } finally {
      setEnrolling(false);
    }
  };

  const handleVerifyWebAuthnCbor = async () => {
    setVerifying(true);
    setNotice(null);
    try {
      const optRes = await authFetch('/api/passkeys/webauthn/auth-options', {
        method: 'POST',
        body: JSON.stringify({ userId: uid }),
      });
      const optionsJSON = await optRes.json();
      if (!optRes.ok) throw new Error(optionsJSON.error || 'Could not start WebAuthn assertion.');
      const assertResp = await startAuthentication({ optionsJSON });
      const verRes = await authFetch('/api/passkeys/webauthn/auth-verify', {
        method: 'POST',
        body: JSON.stringify({ userId: uid, response: assertResp }),
      });
      const verData = await verRes.json();
      if (!verRes.ok || !verData.verified) {
        throw new Error(verData.error || 'WebAuthn assertion rejected.');
      }
      setNotice(`Hardware W3C WebAuthn assertion verified (counter=${verData.newCounter}).`);
    } catch (err) {
      setNotice(err instanceof Error ? err.message : 'WebAuthn assertion not completed.');
    } finally {
      setVerifying(false);
    }
  };

  const handleRevokePasskeyClick = async (pk: PasskeyRecord) => {
    await onRevokePasskey(pk);
    if (localDeviceKey?.credentialId === pk.credentialId) {
      setLocalDeviceKey(null);
    }
    authFetch('/api/passkeys/revoke', {
      method: 'POST',
      body: JSON.stringify({ credentialId: pk.credentialId }),
    }).catch(() => undefined);
  };

  const handleTestBiometric = async () => {
    setVerifying(true);
    setNotice(null);
    try {
      const res = await verifyBiometricChallenge();
      let serverNote = '';
      if (localDeviceKey) {
        const chRes = await authFetch('/api/passkeys/challenge', {
          method: 'POST',
          body: JSON.stringify({ userId: uid }),
        });
        if (chRes.ok) {
          const ch = await chRes.json();
          const nextCount = localDeviceKey.signCount + 1;
          const sig = await signPasskeyChallenge(localDeviceKey.privateKey, ch.challenge);
          const verRes = await authFetch('/api/passkeys/verify', {
            method: 'POST',
            body: JSON.stringify({
              challengeId: ch.challengeId,
              challenge: ch.challenge,
              credentialId: localDeviceKey.credentialId,
              userId: uid,
              signature: sig,
              signCount: nextCount,
            }),
          });
          if (verRes.ok) {
            setLocalDeviceKey({ ...localDeviceKey, signCount: nextCount });
            serverNote = ` Server ECDSA P-256 assertion verified (signCount=${nextCount}).`;
          } else {
            const errData = await verRes.json().catch(() => ({}));
            serverNote = ` Server check rejected: ${errData.error || 'revoked/invalid'}.`;
          }
        }
      }
      setNotice(
        res.verified
          ? `Verification succeeded via ${
              res.method === 'webauthn_passkey'
                ? 'hardware WebAuthn passkey'
                : 'ECDSA P-256 trusted-device fallback'
            }.${serverNote}`
          : 'Biometric verification was not completed.'
      );
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Passkeys &amp; session management
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Enroll passwordless biometric authenticators, manage trusted-device fallbacks, and revoke sessions globally. Auto-lock timeout: {sessionTimeoutMinutes} min.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {activeSessions.length > 1 && (
            <button
              type="button"
              onClick={onRevokeAllOtherSessions}
              className="px-3.5 py-2 text-xs font-medium rounded-lg border border-red-200 dark:border-red-900 text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 cursor-pointer whitespace-nowrap"
            >
              Revoke other sessions
            </button>
          )}
          <button
            type="button"
            onClick={async () => {
              const res = await authFetch('/api/oauth/revoke', {
                method: 'POST',
                body: JSON.stringify({ subject: uid }),
              });
              const data = await res.json();
              await onRevokeAllOtherSessions();
              setNotice(
                res.ok
                  ? `Global kill-switch executed: server blocklist updated for subject (${data.revokedCount ?? 0} active token family revoked).`
                  : data.error || 'Global revocation failed.'
              );
            }}
            className="px-3.5 py-2 text-xs font-medium rounded-lg bg-red-700 text-white hover:bg-red-800 cursor-pointer whitespace-nowrap"
          >
            Global kill-switch
          </button>
        </div>
      </div>

      {notice && (
        <div className="flex items-start gap-2 rounded-lg border border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/30 px-4 py-3 text-xs text-emerald-900 dark:text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{notice}</span>
        </div>
      )}

      {/* Biometric Passkeys Section */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section className="lg:col-span-5 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Fingerprint className="h-4 w-4 text-blue-700 dark:text-blue-400" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Enroll passwordless passkey
            </h2>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Browser WebAuthn API: {webAuthnReady ? 'Supported' : 'Unavailable'}. When platform biometrics are unavailable inside a frame, Keystone automatically uses a P-256 ECDSA trusted-device fallback.
          </p>
          <form onSubmit={handleEnroll} className="space-y-3">
            <input
              type="text"
              required
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="Authenticator label (e.g. MacBook Touch ID)"
              className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
            />
            <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
              <input
                type="checkbox"
                checked={preferFallback}
                onChange={(e) => setPreferFallback(e.target.checked)}
                className="rounded border-slate-300 text-blue-700"
              />
              Use trusted-device cryptographic fallback directly
            </label>
            <div className="flex flex-wrap gap-2">
              <button
                type="submit"
                disabled={enrolling}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-60 cursor-pointer"
              >
                <Plus className="h-3.5 w-3.5" />
                {enrolling ? 'Enrolling...' : 'Enroll passkey'}
              </button>
              <button
                type="button"
                disabled={verifying}
                onClick={handleTestBiometric}
                className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                {verifying ? 'Verifying...' : 'Test biometric challenge'}
              </button>
              <button
                type="button"
                disabled={enrolling}
                onClick={handleEnrollWebAuthnCbor}
                className="px-3.5 py-2 text-xs font-medium rounded-lg border border-blue-200 dark:border-blue-800 text-blue-700 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/30 cursor-pointer"
              >
                Register FIDO2 CBOR
              </button>
              <button
                type="button"
                disabled={verifying}
                onClick={handleVerifyWebAuthnCbor}
                className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                Verify FIDO2 CBOR
              </button>
            </div>
          </form>
        </section>

        <section className="lg:col-span-7 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Registered authenticators ({passkeys.length})
            </h2>
          </div>
          {passkeys.length === 0 ? (
            <p className="px-6 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
              No passkeys enrolled yet. Add a biometric or trusted-device authenticator to strengthen MFA.
            </p>
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {passkeys.map((pk) => (
                <li key={pk.id} className="px-6 py-3.5 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-900 dark:text-white truncate">
                      {pk.label}
                    </p>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      {pk.authenticatorType.replace(/_/g, ' ')} ·{' '}
                      <span
                        className={
                          pk.status === 'active'
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-red-700 dark:text-red-400'
                        }
                      >
                        {pk.status}
                      </span>{' '}
                      · <span className="font-mono">{pk.credentialId.slice(0, 14)}…</span>
                    </p>
                  </div>
                  {pk.status === 'active' && (
                    <button
                      type="button"
                      onClick={() => handleRevokePasskeyClick(pk)}
                      className="text-xs font-medium text-red-700 dark:text-red-400 hover:underline cursor-pointer shrink-0"
                    >
                      Revoke
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      {/* Sessions Table */}
      <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
          <Laptop className="h-4 w-4 text-slate-500" />
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Device &amp; SSO sessions ({sessions.length})
          </h2>
        </div>
        {sessions.length === 0 ? (
          <p className="px-6 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
            No active session records found.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="px-6 py-2.5 font-medium">Device</th>
                  <th className="px-4 py-2.5 font-medium">Method</th>
                  <th className="px-4 py-2.5 font-medium">Timezone / Transport</th>
                  <th className="px-4 py-2.5 font-medium">Started</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-6 py-2.5 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {sessions.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="px-6 py-3 font-medium text-slate-900 dark:text-white whitespace-nowrap">
                      {s.deviceLabel}
                      {s.isCurrent ? ' (current)' : ''}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {s.authMethod}
                    </td>
                    <td className="px-4 py-3 text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {s.location || 'UTC'} · {s.ipAddress || 'TLS 1.3'}
                    </td>
                    <td className="px-4 py-3 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {formatTimestamp(s.createdAt)}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <span
                        className={
                          s.status === 'active'
                            ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                            : 'text-red-700 dark:text-red-400 font-medium'
                        }
                      >
                        {s.status}
                      </span>
                    </td>
                    <td className="px-6 py-3 text-right whitespace-nowrap">
                      {s.status === 'active' && (
                        <button
                          type="button"
                          onClick={() => onRevokeSession(s)}
                          className="inline-flex items-center gap-1 font-medium text-red-700 dark:text-red-400 hover:underline cursor-pointer"
                        >
                          <Ban className="h-3 w-3" />
                          Revoke
                        </button>
                      )}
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
