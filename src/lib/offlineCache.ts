/**
 * Secure offline local cache storing encrypted ciphertext snapshots and metadata
 * (never stores raw API keys, access tokens, or plaintext vault secrets).
 */

import { encryptWithPassphrase, decryptWithPassphrase, type EncryptedBlob } from './crypto';

const CACHE_PREFIX = 'keystone_cache_v1_';
const QUEUE_KEY = 'keystone_offline_queue_v1';

export interface OfflineMutation {
  id: string;
  type: 'connect_app' | 'log_audit' | 'update_policy';
  summary: string;
  payload: Record<string, unknown>;
  queuedAt: string;
}

export function getCacheKey(uid: string, name: string): string {
  return `${CACHE_PREFIX}${uid}_${name}`;
}

export async function writeEncryptedCache(
  uid: string,
  name: string,
  data: unknown,
  passphrase: string
): Promise<number> {
  const serialized = JSON.stringify({
    cachedAt: new Date().toISOString(),
    data,
  });
  const blob = await encryptWithPassphrase(serialized, passphrase);
  const payload = JSON.stringify(blob);
  localStorage.setItem(getCacheKey(uid, name), payload);
  return payload.length;
}

export async function readEncryptedCache<T>(
  uid: string,
  name: string,
  passphrase: string
): Promise<{ cachedAt: string; data: T } | null> {
  const raw = localStorage.getItem(getCacheKey(uid, name));
  if (!raw) return null;
  const blob = JSON.parse(raw) as EncryptedBlob;
  const plaintext = await decryptWithPassphrase(blob, passphrase);
  return JSON.parse(plaintext) as { cachedAt: string; data: T };
}

export function saveMetadataSnapshot(uid: string, snapshot: Record<string, unknown>): void {
  try {
    localStorage.setItem(
      getCacheKey(uid, 'meta_snapshot'),
      JSON.stringify({
        savedAt: new Date().toISOString(),
        snapshot,
      })
    );
  } catch {
    // Ignore storage quota exceptions
  }
}

export function readMetadataSnapshot(uid: string): {
  savedAt: string;
  snapshot: Record<string, unknown>;
} | null {
  try {
    const raw = localStorage.getItem(getCacheKey(uid, 'meta_snapshot'));
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function getOfflineQueue(): OfflineMutation[] {
  try {
    const raw = localStorage.getItem(QUEUE_KEY);
    return raw ? (JSON.parse(raw) as OfflineMutation[]) : [];
  } catch {
    return [];
  }
}

export function enqueueOfflineMutation(mutation: Omit<OfflineMutation, 'id' | 'queuedAt'>): OfflineMutation {
  const queue = getOfflineQueue();
  const item: OfflineMutation = {
    ...mutation,
    id: `q_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    queuedAt: new Date().toISOString(),
  };
  queue.push(item);
  try {
    localStorage.setItem(QUEUE_KEY, JSON.stringify(queue));
  } catch {
    // Ignore quota error
  }
  return item;
}

export function clearOfflineQueue(): void {
  localStorage.removeItem(QUEUE_KEY);
}

export function getLocalCacheStats(uid: string): { entries: number; bytes: number } {
  let entries = 0;
  let bytes = 0;
  for (let i = 0; i < localStorage.length; i++) {
    const key = localStorage.key(i);
    if (key && (key.startsWith(`${CACHE_PREFIX}${uid}_`) || key === QUEUE_KEY)) {
      const value = localStorage.getItem(key) || '';
      entries += 1;
      bytes += key.length + value.length;
    }
  }
  return { entries, bytes };
}

export function clearUserLocalCache(uid: string): void {
  const keysToRemove: string[] = [];
  for (let i = 0; i < localStorage.length; i++) {
    const key = localStorage.key(i);
    if (key && key.startsWith(`${CACHE_PREFIX}${uid}_`)) {
      keysToRemove.push(key);
    }
  }
  keysToRemove.forEach((k) => localStorage.removeItem(k));
}
