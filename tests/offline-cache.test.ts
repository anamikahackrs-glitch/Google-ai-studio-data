import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

// Minimal in-memory localStorage shim scoped strictly to Node test execution
class MemoryStorage {
  private map = new Map<string, string>();
  get length() {
    return this.map.size;
  }
  key(index: number) {
    return Array.from(this.map.keys())[index] ?? null;
  }
  getItem(k: string) {
    return this.map.get(k) ?? null;
  }
  setItem(k: string, v: string) {
    this.map.set(k, String(v));
  }
  removeItem(k: string) {
    this.map.delete(k);
  }
  clear() {
    this.map.clear();
  }
}

const memStorage = new MemoryStorage();
Object.defineProperty(globalThis, 'localStorage', {
  value: memStorage,
  configurable: true,
});

import {
  clearOfflineQueue,
  clearUserLocalCache,
  enqueueOfflineMutation,
  getCacheKey,
  getLocalCacheStats,
  getOfflineQueue,
  readEncryptedCache,
  writeEncryptedCache,
} from '../src/lib/offlineCache.ts';

describe('Encrypted Offline Cache & Sync Queue', () => {
  beforeEach(() => {
    memStorage.clear();
  });

  it('encrypts cached snapshots with AES-256-GCM and never stores plaintext', async () => {
    const secretPayload = { tokenName: 'VaultRootToken', value: 'SUPER_SECRET_OFFLINE_VALUE_77' };
    const passphrase = 'OfflineVaultPassphrase#2026';

    const bytes = await writeEncryptedCache('uid-1', 'vault', secretPayload, passphrase);
    assert.ok(bytes > 0);

    const rawStored = memStorage.getItem(getCacheKey('uid-1', 'vault'));
    assert.ok(rawStored);
    assert.equal(rawStored.includes('SUPER_SECRET_OFFLINE_VALUE_77'), false);
    assert.equal(rawStored.includes('VaultRootToken'), false);

    const loaded = await readEncryptedCache<typeof secretPayload>('uid-1', 'vault', passphrase);
    assert.deepEqual(loaded?.data, secretPayload);

    await assert.rejects(() => readEncryptedCache('uid-1', 'vault', 'WrongOfflinePassphrase'));
  });

  it('isolates cached entries per user and wipes only the target user on clear', async () => {
    await writeEncryptedCache('uid-a', 'apps', { apps: ['GitHub'] }, 'pass-a-123456');
    await writeEncryptedCache('uid-b', 'apps', { apps: ['Slack'] }, 'pass-b-123456');

    assert.equal(getLocalCacheStats('uid-a').entries, 1);
    clearUserLocalCache('uid-a');
    assert.equal(getLocalCacheStats('uid-a').entries, 0);
    assert.equal(getLocalCacheStats('uid-b').entries, 1);
  });

  it('queues offline mutations and clears them cleanly after sync', () => {
    const queued = enqueueOfflineMutation({
      type: 'log_audit',
      summary: 'Offline vault unlock logged',
      payload: { target: 'vault' },
    });
    assert.match(queued.id, /^q_/);
    assert.equal(getOfflineQueue().length, 1);

    clearOfflineQueue();
    assert.equal(getOfflineQueue().length, 0);
  });
});
