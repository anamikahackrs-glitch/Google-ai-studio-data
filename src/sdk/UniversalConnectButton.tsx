/**
 * /src/sdk/UniversalConnectButton.tsx
 * Drop-in <UniversalConnectButton /> React SDK component.
 * Performs biometric passkey verification + real OAuth 2.1 PKCE (S256) exchange.
 */

import { useState } from 'react';
import { Fingerprint, CheckCircle2, RotateCw, Ban } from 'lucide-react';
import { OneTapConnectClient, type TokenBundle } from './client';
import { verifyBiometricChallenge } from '../lib/webauthn';

export interface UniversalConnectButtonProps {
  issuer?: string;
  clientId: string;
  redirectUri: string;
  scopes?: string[];
  subject: string;
  email: string;
  label?: string;
  onConnected?: (payload: { tokens: TokenBundle; userinfo: Record<string, unknown>; authMethod: string }) => void;
  onError?: (message: string) => void;
}

export function UniversalConnectButton({
  issuer,
  clientId,
  redirectUri,
  scopes = ['openid', 'profile', 'email'],
  subject,
  email,
  label = 'Connect with One-Tap SSO',
  onConnected,
  onError,
}: UniversalConnectButtonProps) {
  const [status, setStatus] = useState<'idle' | 'verifying' | 'connected' | 'revoked'>('idle');
  const [tokens, setTokens] = useState<TokenBundle | null>(null);
  const [authMethod, setAuthMethod] = useState<string>('');
  const [error, setError] = useState<string | null>(null);
  const [rotationCount, setRotationCount] = useState(0);

  const client = new OneTapConnectClient({
    issuer: issuer || (typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000'),
    clientId,
    redirectUri,
    scopes,
  });

  const handleConnect = async () => {
    setStatus('verifying');
    setError(null);
    try {
      const bio = await verifyBiometricChallenge();
      if (!bio.verified) {
        throw new Error('Biometric verification cancelled.');
      }
      const res = await client.runPkceConnectFlow({ subject, email });
      setTokens(res.tokens);
      setAuthMethod(
        bio.method === 'webauthn_passkey' ? 'WebAuthn Passkey' : 'ECDSA Device Fallback'
      );
      setRotationCount(0);
      setStatus('connected');
      onConnected?.({ tokens: res.tokens, userinfo: res.userinfo, authMethod: bio.method });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'One-Tap SSO handshake failed.';
      setError(msg);
      setStatus('idle');
      onError?.(msg);
    }
  };

  const handleRotate = async () => {
    if (!tokens) return;
    setError(null);
    try {
      const next = await client.rotateRefreshToken(tokens.refresh_token);
      setTokens(next);
      setRotationCount((c) => c + 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Rotation failed.');
    }
  };

  const handleRevoke = async () => {
    if (!tokens) return;
    try {
      await client.revoke({ jti: tokens.jti });
      setTokens(null);
      setStatus('revoked');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Revocation failed.');
    }
  };

  if (status === 'connected' && tokens) {
    return (
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-2 text-xs text-emerald-700 dark:text-emerald-400">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span className="font-medium">
            Connected via {authMethod} · JWT TTL {Math.round(tokens.expires_in / 60)}m · Rotations: {rotationCount}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleRotate}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
          >
            <RotateCw className="h-3.5 w-3.5" />
            Rotate refresh token
          </button>
          <button
            type="button"
            onClick={handleRevoke}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-red-700 text-white text-xs font-medium hover:bg-red-800 cursor-pointer"
          >
            <Ban className="h-3.5 w-3.5" />
            Revoke JWT
          </button>
        </div>
        <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 break-all">
          jti: {tokens.jti} · family: {tokens.family_id}
        </p>
        {error && <p className="text-xs text-red-700 dark:text-red-400">{error}</p>}
      </div>
    );
  }

  return (
    <div className="space-y-2">
      <button
        type="button"
        onClick={handleConnect}
        disabled={status === 'verifying'}
        className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap"
      >
        <Fingerprint className="h-4 w-4" />
        {status === 'verifying' ? 'Verifying passkey & PKCE...' : label}
      </button>
      {status === 'revoked' && (
        <p className="text-xs text-amber-700 dark:text-amber-400">
          Previous token added to server revocation blocklist. Click above to re-authenticate.
        </p>
      )}
      {error && <p className="text-xs text-red-700 dark:text-red-400">{error}</p>}
    </div>
  );
}
