import { useEffect, useState } from 'react';
import { Lock, Unlock, Plus, Trash2, Eye, EyeOff, RefreshCw, HardDrive } from 'lucide-react';
import {
  computeKeyFingerprint,
  decryptWithPassphrase,
  encryptWithPassphrase,
  generateRecoveryPhrase,
} from '../lib/crypto';
import {
  clearUserLocalCache,
  getLocalCacheStats,
  getOfflineQueue,
  writeEncryptedCache,
} from '../lib/offlineCache';
import {
  clearIndexedDbVault,
  getIndexedDbStats,
  loadEncryptedVaultFromIndexedDb,
  queueOfflineAuditEvent,
  saveEncryptedVaultToIndexedDb,
} from '../dashboard/indexedDbStore';
import { formatTimestamp } from '../lib/firestoreStore';
import type { VaultItem } from '../types/keystone';

interface VaultViewProps {
  uid: string;
  vaultItems: VaultItem[];
  vaultPassphrase: string | null;
  vaultFingerprint: string | null;
  isOnline: boolean;
  onUnlockVault: (passphrase: string, fingerprint: string) => Promise<void>;
  onLockVault: () => void;
  onAddVaultItem: (input: {
    label: string;
    category: VaultItem['category'];
    ciphertext: string;
    iv: string;
    salt: string;
  }) => Promise<void>;
  onDeleteVaultItem: (item: VaultItem) => Promise<void>;
  onRefreshSync: () => Promise<void>;
}

export function VaultView({
  uid,
  vaultItems,
  vaultPassphrase,
  vaultFingerprint,
  isOnline,
  onUnlockVault,
  onLockVault,
  onAddVaultItem,
  onDeleteVaultItem,
  onRefreshSync,
}: VaultViewProps) {
  const [passInput, setPassInput] = useState('');
  const [unlocking, setUnlocking] = useState(false);

  const [newLabel, setNewLabel] = useState('');
  const [newCategory, setNewCategory] = useState<VaultItem['category']>('api_secret');
  const [newSecret, setNewSecret] = useState('');
  const [saving, setSaving] = useState(false);

  const [decryptedMap, setDecryptedMap] = useState<Record<string, string>>({});
  const [decryptErrors, setDecryptErrors] = useState<Record<string, string>>({});
  const [cacheNotice, setCacheNotice] = useState<string | null>(null);
  const [idbStats, setIdbStats] = useState<{ vaultRecords: number; queuedAudits: number }>({
    vaultRecords: 0,
    queuedAudits: 0,
  });

  useEffect(() => {
    void getIndexedDbStats().then(setIdbStats).catch(() => undefined);
  }, [cacheNotice, vaultItems.length]);

  const cacheStats = getLocalCacheStats(uid);
  const offlineQueue = getOfflineQueue();

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (passInput.trim().length < 8) return;
    setUnlocking(true);
    try {
      const fp = await computeKeyFingerprint(passInput.trim());
      await onUnlockVault(passInput.trim(), fp);
      setPassInput('');
      setDecryptedMap({});
      setDecryptErrors({});
    } finally {
      setUnlocking(false);
    }
  };

  const handleStoreItem = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vaultPassphrase || !newLabel.trim() || !newSecret) return;
    setSaving(true);
    try {
      const encrypted = await encryptWithPassphrase(newSecret, vaultPassphrase);
      await onAddVaultItem({
        label: newLabel.trim(),
        category: newCategory,
        ...encrypted,
      });
      setNewLabel('');
      setNewSecret('');
    } finally {
      setSaving(false);
    }
  };

  const handleToggleReveal = async (item: VaultItem) => {
    if (!vaultPassphrase) return;
    if (decryptedMap[item.id]) {
      setDecryptedMap((prev) => {
        const next = { ...prev };
        delete next[item.id];
        return next;
      });
      return;
    }
    try {
      const plain = await decryptWithPassphrase(
        { ciphertext: item.ciphertext, iv: item.iv, salt: item.salt },
        vaultPassphrase
      );
      setDecryptedMap((prev) => ({ ...prev, [item.id]: plain }));
      setDecryptErrors((prev) => {
        const next = { ...prev };
        delete next[item.id];
        return next;
      });
    } catch {
      setDecryptErrors((prev) => ({
        ...prev,
        [item.id]: 'Passphrase does not match the key used to encrypt this record.',
      }));
    }
  };

  const handleEncryptLocalCache = async () => {
    if (!vaultPassphrase) return;
    const bytes = await writeEncryptedCache(uid, 'vault_items', vaultItems, vaultPassphrase);
    const idbRes = await saveEncryptedVaultToIndexedDb(uid, vaultItems, vaultPassphrase);
    await queueOfflineAuditEvent({
      id: `off_${Date.now()}`,
      action: 'vault.offline_snapshot_saved',
      target: `vault_${uid}`,
      timestamp: idbRes.savedAt,
    });
    const readBack = await loadEncryptedVaultFromIndexedDb<VaultItem[]>(uid, vaultPassphrase);
    setIdbStats(await getIndexedDbStats());
    setCacheNotice(
      `Encrypted offline IndexedDB (${idbRes.byteLength} bytes) & localStorage (${bytes} bytes) verified — ${readBack?.data.length ?? 0} record(s) decrypted in roundtrip.`
    );
  };

  const handleVerifyOfflineRestore = async () => {
    if (!vaultPassphrase) return;
    try {
      const restored = await loadEncryptedVaultFromIndexedDb<VaultItem[]>(uid, vaultPassphrase);
      if (!restored) {
        setCacheNotice('No encrypted IndexedDB snapshot found yet. Click "Encrypt to IndexedDB" first.');
        return;
      }
      setCacheNotice(
        `Offline restore verified: decrypted ${restored.data.length} record(s) from IndexedDB snapshot saved at ${new Date(restored.savedAt).toLocaleString()}.`
      );
    } catch {
      setCacheNotice('Offline restore failed: master passphrase does not match the encrypted IndexedDB snapshot.');
    }
  };

  const handleTestKmsEnvelope = async () => {
    const res = await fetch('/api/kms/envelope-seal', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        metadata: JSON.stringify({ uid, vaultItemCount: vaultItems.length, sealedAt: new Date().toISOString() }),
      }),
    });
    const data = await res.json();
    if (res.ok) {
      setCacheNotice(`KMS envelope sealed metadata via unique DEK (wrapped DEK fingerprint: ${data.wrappedDekFingerprint}).`);
    } else {
      setCacheNotice(data.error || 'KMS envelope sealing failed.');
    }
  };

  const handleClearCache = async () => {
    clearUserLocalCache(uid);
    await clearIndexedDbVault(uid);
    setIdbStats(await getIndexedDbStats());
    setCacheNotice('Encrypted IndexedDB and localStorage caches cleared from this browser.');
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Zero-knowledge vault &amp; offline cache
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Client-side AES-256-GCM encryption derived with PBKDF2-SHA256 (100,000 iterations). Your passphrase stays strictly in memory.
          </p>
        </div>
        {vaultPassphrase && (
          <button
            type="button"
            onClick={() => {
              setDecryptedMap({});
              onLockVault();
            }}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer shrink-0"
          >
            <Lock className="h-3.5 w-3.5" />
            Lock vault
          </button>
        )}
      </div>

      {/* Cryptographic Posture Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800 text-xs">
        <div className="p-4">
          <p className="text-slate-500 dark:text-slate-400">Cipher suite</p>
          <p className="font-mono font-semibold text-slate-900 dark:text-white mt-1">AES-256-GCM</p>
        </div>
        <div className="p-4">
          <p className="text-slate-500 dark:text-slate-400">Key derivation</p>
          <p className="font-mono font-semibold text-slate-900 dark:text-white mt-1">PBKDF2-SHA256</p>
        </div>
        <div className="p-4">
          <p className="text-slate-500 dark:text-slate-400">Transport security</p>
          <p className="font-mono font-semibold text-slate-900 dark:text-white mt-1">TLS 1.3</p>
        </div>
        <div className="p-4">
          <p className="text-slate-500 dark:text-slate-400">Network / Cache</p>
          <p className="font-mono font-semibold text-slate-900 dark:text-white mt-1">
            {isOnline ? 'Online' : 'Offline'} · {offlineQueue.length} queued
          </p>
        </div>
      </section>

      {!vaultPassphrase ? (
        <section className="max-w-xl border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-4">
          <div className="flex items-center gap-2 text-slate-900 dark:text-white">
            <Lock className="h-4 w-4 text-blue-700 dark:text-blue-400" />
            <h2 className="text-sm font-semibold">Unlock vault session</h2>
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            Enter a master passphrase (minimum 8 characters) or generate a cryptographic recovery key. Keystone never transmits or stores your passphrase.
          </p>
          <form onSubmit={handleUnlock} className="space-y-3">
            <input
              type="password"
              required
              minLength={8}
              value={passInput}
              onChange={(e) => setPassInput(e.target.value)}
              placeholder="Enter master passphrase (8+ chars)"
              className="w-full px-3 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="submit"
                disabled={unlocking || passInput.trim().length < 8}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-60 cursor-pointer"
              >
                <Unlock className="h-3.5 w-3.5" />
                {unlocking ? 'Deriving key...' : 'Unlock vault'}
              </button>
              <button
                type="button"
                onClick={() => setPassInput(generateRecoveryPhrase())}
                className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                Generate 192-bit key
              </button>
            </div>
          </form>
        </section>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Add Encrypted Secret Form */}
          <section className="lg:col-span-5 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Encrypt &amp; store secret
              </h2>
              <p className="text-xs font-mono text-slate-500 dark:text-slate-400 mt-1 break-all">
                Key fingerprint: {vaultFingerprint}
              </p>
            </div>
            <form onSubmit={handleStoreItem} className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Label
                </label>
                <input
                  type="text"
                  required
                  value={newLabel}
                  onChange={(e) => setNewLabel(e.target.value)}
                  placeholder="e.g. Stripe Webhook Secret"
                  className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Category
                </label>
                <select
                  value={newCategory}
                  onChange={(e) => setNewCategory(e.target.value as VaultItem['category'])}
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                >
                  <option value="api_secret">API Secret</option>
                  <option value="login">Login Credential</option>
                  <option value="ssh_key">SSH Key</option>
                  <option value="certificate">TLS Certificate</option>
                  <option value="recovery_note">Recovery Note</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Plaintext secret (encrypted before sync)
                </label>
                <textarea
                  required
                  rows={3}
                  value={newSecret}
                  onChange={(e) => setNewSecret(e.target.value)}
                  placeholder="Paste credential, token, or private recovery note..."
                  className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                />
              </div>
              <button
                type="submit"
                disabled={saving}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-60 cursor-pointer"
              >
                <Plus className="h-3.5 w-3.5" />
                {saving ? 'Encrypting...' : 'Encrypt & sync to vault'}
              </button>
            </form>
          </section>

          {/* Encrypted Vault Items List */}
          <section className="lg:col-span-7 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Stored ciphertext records ({vaultItems.length})
              </h2>
            </div>
            {vaultItems.length === 0 ? (
              <p className="px-6 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
                No encrypted secrets stored yet. Records are saved strictly as AES-256-GCM ciphertext, IV, and random salt.
              </p>
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {vaultItems.map((item) => {
                  const revealed = decryptedMap[item.id];
                  const err = decryptErrors[item.id];
                  return (
                    <li key={item.id} className="px-6 py-4 space-y-2">
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <p className="text-sm font-medium text-slate-900 dark:text-white truncate">
                            {item.label}
                          </p>
                          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                            {item.category} · {formatTimestamp(item.createdAt)}
                          </p>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <button
                            type="button"
                            onClick={() => handleToggleReveal(item)}
                            className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                          >
                            {revealed ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                            {revealed ? 'Hide' : 'Decrypt'}
                          </button>
                          <button
                            type="button"
                            onClick={() => onDeleteVaultItem(item)}
                            aria-label={`Delete ${item.label}`}
                            className="p-1 text-slate-400 hover:text-red-600 cursor-pointer"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>
                      {revealed ? (
                        <pre className="text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg p-3 overflow-x-auto text-slate-900 dark:text-slate-100">
                          {revealed}
                        </pre>
                      ) : (
                        <p className="text-[11px] font-mono text-slate-400 truncate">
                          ciphertext: {item.ciphertext.slice(0, 48)}…
                        </p>
                      )}
                      {err && <p className="text-xs text-red-700 dark:text-red-400">{err}</p>}
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        </div>
      )}

      {/* Offline Support & Local Cache Controls */}
      <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <HardDrive className="h-5 w-5 text-slate-500 shrink-0 mt-0.5" />
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Encrypted local offline cache
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">
              {cacheStats.entries} localStorage entry(ies) ({(cacheStats.bytes / 1024).toFixed(1)} KB) · {idbStats.vaultRecords} IndexedDB snapshot(s) · {idbStats.queuedAudits} queued audit event(s) · Raw secrets are never cached.
            </p>
            {cacheNotice && (
              <p className="text-xs text-emerald-700 dark:text-emerald-400 mt-1">{cacheNotice}</p>
            )}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {vaultPassphrase && (
            <>
              <button
                type="button"
                onClick={handleEncryptLocalCache}
                className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                Encrypt to IndexedDB
              </button>
              <button
                type="button"
                onClick={handleVerifyOfflineRestore}
                className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                Verify offline restore
              </button>
            </>
          )}
          <button
            type="button"
            onClick={handleTestKmsEnvelope}
            className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
          >
            Test KMS envelope
          </button>
          <button
            type="button"
            onClick={onRefreshSync}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-slate-900 dark:bg-white text-white dark:text-slate-900 cursor-pointer"
          >
            <RefreshCw className="h-3 w-3" />
            Sync now
          </button>
          <button
            type="button"
            onClick={handleClearCache}
            className="px-3 py-1.5 text-xs font-medium rounded-lg text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 cursor-pointer"
          >
            Clear cache
          </button>
        </div>
      </section>
    </div>
  );
}
