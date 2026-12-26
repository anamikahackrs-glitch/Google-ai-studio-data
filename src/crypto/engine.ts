/**
 * /src/crypto/engine.ts
 * Core Zero-Knowledge Cryptography & Envelope Encryption primitives
 * built natively on Web Crypto API (compatible with browsers & Node 22+).
 */

import { argon2id } from '@noble/hashes/argon2.js';

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();

export interface KdfParams {
  t: number;
  m: number;
  p: number;
}

export interface EncryptedPayload {
  ciphertext: string;
  iv: string;
  salt: string;
  algorithm: 'AES-256-GCM';
  kdf?: 'argon2id' | 'pbkdf2';
  kdfParams?: KdfParams;
}

export const DEFAULT_ARGON2ID_PARAMS: KdfParams = { t: 2, m: 19456, p: 1 };

export interface EnvelopeSealedData {
  wrappedDek: string;
  dekIv: string;
  ciphertext: string;
  dataIv: string;
  keyVersion: string;
  algorithm: 'AES-256-GCM-ENVELOPE';
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(b64url: string): Uint8Array<ArrayBuffer> {
  const padLen = (4 - (b64url.length % 4)) % 4;
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  return base64ToBytes(padded);
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', ENCODER.encode(input));
  return bytesToHex(new Uint8Array(digest));
}

export async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', ENCODER.encode(input));
  return bytesToBase64Url(new Uint8Array(digest));
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    ENCODER.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, ENCODER.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

export async function deriveAes256Key(
  passphrase: string,
  salt: Uint8Array<ArrayBuffer>,
  iterations = 100_000
): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey(
    'raw',
    ENCODER.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

export async function deriveAes256KeyArgon2id(
  passphrase: string,
  salt: Uint8Array<ArrayBuffer>,
  params: KdfParams = DEFAULT_ARGON2ID_PARAMS
): Promise<CryptoKey> {
  const derived = argon2id(ENCODER.encode(passphrase), salt, {
    t: params.t,
    m: params.m,
    p: params.p,
    dkLen: 32,
  });
  const keyBuf = new ArrayBuffer(32);
  new Uint8Array(keyBuf).set(derived);
  return crypto.subtle.importKey(
    'raw',
    keyBuf,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

export async function encryptAes256Gcm(
  plaintext: string,
  passphrase: string,
  options?: { kdf?: 'argon2id' | 'pbkdf2'; kdfParams?: KdfParams }
): Promise<EncryptedPayload> {
  const kdf = options?.kdf ?? 'argon2id';
  const salt = new Uint8Array(new ArrayBuffer(16));
  crypto.getRandomValues(salt);
  const iv = new Uint8Array(new ArrayBuffer(12));
  crypto.getRandomValues(iv);

  const kdfParams = kdf === 'argon2id' ? options?.kdfParams ?? DEFAULT_ARGON2ID_PARAMS : undefined;
  const key =
    kdf === 'argon2id'
      ? await deriveAes256KeyArgon2id(passphrase, salt, kdfParams)
      : await deriveAes256Key(passphrase, salt);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    ENCODER.encode(plaintext)
  );

  return {
    ciphertext: bytesToBase64(new Uint8Array(encrypted)),
    iv: bytesToBase64(iv),
    salt: bytesToBase64(salt),
    algorithm: 'AES-256-GCM',
    kdf,
    ...(kdfParams ? { kdfParams } : {}),
  };
}

export async function decryptAes256Gcm(payload: EncryptedPayload, passphrase: string): Promise<string> {
  const salt = base64ToBytes(payload.salt);
  const iv = base64ToBytes(payload.iv);
  const ciphertext = base64ToBytes(payload.ciphertext);
  const key =
    payload.kdf === 'argon2id'
      ? await deriveAes256KeyArgon2id(passphrase, salt, payload.kdfParams ?? DEFAULT_ARGON2ID_PARAMS)
      : await deriveAes256Key(passphrase, salt);
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  return DECODER.decode(plaintext);
}

/**
 * Envelope Encryption (KMS Pattern):
 * Generates a unique random 256-bit Data Encryption Key (DEK) per record,
 * encrypts data with DEK, and wraps (encrypts) the DEK using the Key Encryption Key (KEK).
 */
export async function envelopeEncrypt(
  plaintext: string,
  kek: CryptoKey,
  keyVersion = 'kms-v1'
): Promise<EnvelopeSealedData> {
  const dek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, [
    'encrypt',
    'decrypt',
  ]);
  const rawDek = await crypto.subtle.exportKey('raw', dek);

  const dataIv = new Uint8Array(new ArrayBuffer(12));
  crypto.getRandomValues(dataIv);
  const dekIv = new Uint8Array(new ArrayBuffer(12));
  crypto.getRandomValues(dekIv);

  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: dataIv },
    dek,
    ENCODER.encode(plaintext)
  );
  const wrappedDek = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: dekIv },
    kek,
    rawDek
  );

  return {
    wrappedDek: bytesToBase64(new Uint8Array(wrappedDek)),
    dekIv: bytesToBase64(dekIv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
    dataIv: bytesToBase64(dataIv),
    keyVersion,
    algorithm: 'AES-256-GCM-ENVELOPE',
  };
}

export async function envelopeDecrypt(
  sealed: EnvelopeSealedData,
  kek: CryptoKey
): Promise<string> {
  const rawDek = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToBytes(sealed.dekIv) },
    kek,
    base64ToBytes(sealed.wrappedDek)
  );
  const dek = await crypto.subtle.importKey('raw', rawDek, { name: 'AES-GCM' }, false, ['decrypt']);
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToBytes(sealed.dataIv) },
    dek,
    base64ToBytes(sealed.ciphertext)
  );
  return DECODER.decode(plaintext);
}

const KEY_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

export async function generateScopedApiKey(
  environment: 'production' | 'sandbox',
  prefixStyle: 'sk' | 'ks' = 'sk'
): Promise<{ rawKey: string; prefix: string; keyHash: string }> {
  const envTag = environment === 'production' ? 'live' : 'test';
  const rand = new Uint8Array(36);
  crypto.getRandomValues(rand);
  const body = Array.from(rand, (b) => KEY_ALPHABET[b % KEY_ALPHABET.length]).join('');
  const rawKey = `${prefixStyle}_${envTag}_${body}`;
  const prefix = `${prefixStyle}_${envTag}_${body.slice(0, 8)}`;
  const keyHash = await sha256Hex(rawKey);
  return { rawKey, prefix, keyHash };
}

export async function constantTimeHexEqual(a: string, b: string): Promise<boolean> {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function verifyApiKeyAgainstHash(rawKey: string, storedHash: string): Promise<boolean> {
  const candidate = await sha256Hex(rawKey.trim());
  return constantTimeHexEqual(candidate, storedHash.toLowerCase());
}

/**
 * Cryptographic Audit Log Hash Chaining (Tamper-Evident Append-Only Ledger)
 */
export interface ChainableAuditEntry {
  id: string;
  action: string;
  actorEmail: string;
  target: string;
  timestamp: string;
  prevHash?: string;
  entryHash?: string;
}

export async function computeAuditLinkHash(
  entry: Omit<ChainableAuditEntry, 'entryHash'>,
  prevHash: string
): Promise<string> {
  const canonical = JSON.stringify({
    id: entry.id,
    action: entry.action,
    actorEmail: entry.actorEmail,
    target: entry.target,
    timestamp: entry.timestamp,
    prevHash,
  });
  return sha256Hex(canonical);
}

export async function buildAuditHashChain<T extends Omit<ChainableAuditEntry, 'prevHash' | 'entryHash'>>(
  entries: T[]
): Promise<(T & { prevHash: string; entryHash: string })[]> {
  const genesis = '0'.repeat(64);
  let prev = genesis;
  const chained: (T & { prevHash: string; entryHash: string })[] = [];
  for (const entry of entries) {
    const entryHash = await computeAuditLinkHash(entry, prev);
    chained.push({ ...entry, prevHash: prev, entryHash });
    prev = entryHash;
  }
  return chained;
}

export async function verifyAuditHashChain(
  entries: (ChainableAuditEntry & { prevHash: string; entryHash: string })[]
): Promise<{ valid: boolean; checked: number; brokenAtIndex: number | null; headHash: string }> {
  let expectedPrev = '0'.repeat(64);
  for (let i = 0; i < entries.length; i++) {
    const item = entries[i];
    if (item.prevHash !== expectedPrev) {
      return { valid: false, checked: i + 1, brokenAtIndex: i, headHash: expectedPrev };
    }
    const recomputed = await computeAuditLinkHash(item, item.prevHash);
    if (!(await constantTimeHexEqual(recomputed, item.entryHash))) {
      return { valid: false, checked: i + 1, brokenAtIndex: i, headHash: expectedPrev };
    }
    expectedPrev = item.entryHash;
  }
  return { valid: true, checked: entries.length, brokenAtIndex: null, headHash: expectedPrev };
}
