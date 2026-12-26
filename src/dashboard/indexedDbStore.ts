/**
 * /src/dashboard/indexedDbStore.ts
 * Encrypted IndexedDB Offline Vault & Queued Audit Log Storage.
 * Strictly stores AES-256-GCM ciphertext blobs derived via PBKDF2-SHA256.
 */

import { encryptAes256Gcm, decryptAes256Gcm, type EncryptedPayload } from '../crypto/engine';

const DB_NAME = 'keystone_zk_offline_v1';
const DB_VERSION = 1;
const STORE_VAULT = 'encrypted_vault';
const STORE_AUDIT = 'queued_audit';

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE_VAULT)) {
        db.createObjectStore(STORE_VAULT, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(STORE_AUDIT)) {
        db.createObjectStore(STORE_AUDIT, { keyPath: 'id' });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('Failed to open IndexedDB.'));
  });
}

export async function saveEncryptedVaultToIndexedDb(
  uid: string,
  data: unknown,
  passphrase: string
): Promise<{ savedAt: string; byteLength: number }> {
  const savedAt = new Date().toISOString();
  const payload = await encryptAes256Gcm(JSON.stringify({ savedAt, data }), passphrase);
  const db = await openDatabase();
  const record = { id: `vault_${uid}`, payload, savedAt };
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE_VAULT, 'readwrite');
    tx.objectStore(STORE_VAULT).put(record);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error('Failed writing encrypted IndexedDB snapshot.'));
  });
  db.close();
  return { savedAt, byteLength: JSON.stringify(payload).length };
}

export async function loadEncryptedVaultFromIndexedDb<T>(
  uid: string,
  passphrase: string
): Promise<{ savedAt: string; data: T } | null> {
  const db = await openDatabase();
  const record = await new Promise<{ id: string; payload: EncryptedPayload; savedAt: string } | undefined>(
    (resolve, reject) => {
      const tx = db.transaction(STORE_VAULT, 'readonly');
      const req = tx.objectStore(STORE_VAULT).get(`vault_${uid}`);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error('Failed reading IndexedDB vault.'));
    }
  );
  db.close();
  if (!record) return null;
  const plain = await decryptAes256Gcm(record.payload, passphrase);
  return JSON.parse(plain) as { savedAt: string; data: T };
}

export interface QueuedOfflineAuditEntry {
  id: string;
  action: string;
  target: string;
  timestamp: string;
}

export async function queueOfflineAuditEvent(entry: QueuedOfflineAuditEntry): Promise<void> {
  const db = await openDatabase();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE_AUDIT, 'readwrite');
    tx.objectStore(STORE_AUDIT).put(entry);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}

export async function listQueuedOfflineAuditEvents(): Promise<QueuedOfflineAuditEntry[]> {
  if (typeof indexedDB === 'undefined') return [];
  const db = await openDatabase();
  const rows = await new Promise<QueuedOfflineAuditEntry[]>((resolve, reject) => {
    const tx = db.transaction(STORE_AUDIT, 'readonly');
    const req = tx.objectStore(STORE_AUDIT).getAll();
    req.onsuccess = () => resolve((req.result as QueuedOfflineAuditEntry[]) ?? []);
    req.onerror = () => reject(req.error);
  });
  db.close();
  return rows;
}

export async function removeQueuedOfflineAuditEvents(ids: string[]): Promise<void> {
  if (typeof indexedDB === 'undefined' || ids.length === 0) return;
  const db = await openDatabase();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE_AUDIT, 'readwrite');
    const store = tx.objectStore(STORE_AUDIT);
    for (const id of ids) store.delete(id);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}

export async function syncQueuedOfflineAuditEvents(
  uploader: (entry: QueuedOfflineAuditEntry) => Promise<void>
): Promise<{ synced: number; remaining: number }> {
  const pending = await listQueuedOfflineAuditEvents();
  if (pending.length === 0) return { synced: 0, remaining: 0 };
  const completed: string[] = [];
  for (const item of pending) {
    try {
      await uploader(item);
      completed.push(item.id);
    } catch {
      break;
    }
  }
  await removeQueuedOfflineAuditEvents(completed);
  return { synced: completed.length, remaining: pending.length - completed.length };
}

export async function getIndexedDbStats(): Promise<{ vaultRecords: number; queuedAudits: number }> {
  if (typeof indexedDB === 'undefined') return { vaultRecords: 0, queuedAudits: 0 };
  const db = await openDatabase();
  const countStore = (name: string) =>
    new Promise<number>((resolve, reject) => {
      const tx = db.transaction(name, 'readonly');
      const req = tx.objectStore(name).count();
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  const [vaultRecords, queuedAudits] = await Promise.all([
    countStore(STORE_VAULT),
    countStore(STORE_AUDIT),
  ]);
  db.close();
  return { vaultRecords, queuedAudits };
}

export async function clearIndexedDbVault(uid: string): Promise<void> {
  if (typeof indexedDB === 'undefined') return;
  const db = await openDatabase();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction([STORE_VAULT, STORE_AUDIT], 'readwrite');
    tx.objectStore(STORE_VAULT).delete(`vault_${uid}`);
    tx.objectStore(STORE_AUDIT).clear();
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}
