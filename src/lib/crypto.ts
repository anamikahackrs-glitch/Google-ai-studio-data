/**
 * Client-side Zero-Knowledge Cryptography (Web Crypto API)
 * - AES-256-GCM authenticated encryption
 * - PBKDF2-SHA256 key derivation (100,000 iterations)
 * - SHA-256 API key hashing (raw keys are never persisted)
 */

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', TEXT_ENCODER.encode(input));
  return bytesToHex(new Uint8Array(digest));
}

export async function deriveVaultKey(passphrase: string, saltBytes: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    TEXT_ENCODER.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: 100_000,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

export async function computeKeyFingerprint(passphrase: string): Promise<string> {
  const hex = await sha256Hex(`keystone-zk-fp-v1:${passphrase}`);
  return hex.slice(0, 24).toUpperCase().match(/.{1,4}/g)?.join(':') || hex.slice(0, 16);
}

export interface EncryptedBlob {
  ciphertext: string;
  iv: string;
  salt: string;
}

export async function encryptWithPassphrase(plaintext: string, passphrase: string): Promise<EncryptedBlob> {
  const saltBuf = new ArrayBuffer(16);
  const saltBytes = new Uint8Array(saltBuf);
  crypto.getRandomValues(saltBytes);

  const ivBuf = new ArrayBuffer(12);
  const ivBytes = new Uint8Array(ivBuf);
  crypto.getRandomValues(ivBytes);

  const key = await deriveVaultKey(passphrase, saltBytes);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: ivBytes },
    key,
    TEXT_ENCODER.encode(plaintext)
  );

  return {
    ciphertext: bytesToBase64(new Uint8Array(encrypted)),
    iv: bytesToBase64(ivBytes),
    salt: bytesToBase64(saltBytes),
  };
}

export async function decryptWithPassphrase(blob: EncryptedBlob, passphrase: string): Promise<string> {
  const saltBytes = base64ToBytes(blob.salt);
  const ivBytes = base64ToBytes(blob.iv);
  const cipherBytes = base64ToBytes(blob.ciphertext);

  const key = await deriveVaultKey(passphrase, saltBytes);
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: ivBytes },
    key,
    cipherBytes
  );
  return TEXT_DECODER.decode(decrypted);
}

const ALPHANUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

export async function generateApiKey(environment: 'production' | 'sandbox'): Promise<{
  rawKey: string;
  prefix: string;
  keyHash: string;
}> {
  const envTag = environment === 'production' ? 'live' : 'test';
  const randomBytes = new Uint8Array(36);
  crypto.getRandomValues(randomBytes);
  const secretPart = Array.from(randomBytes, (b) => ALPHANUM[b % ALPHANUM.length]).join('');
  const rawKey = `sk_${envTag}_${secretPart}`;
  const prefix = `sk_${envTag}_${secretPart.slice(0, 8)}`;
  const keyHash = await sha256Hex(rawKey);
  return { rawKey, prefix, keyHash };
}

export function generateRecoveryPhrase(): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes).match(/.{1,6}/g)?.join('-') || bytesToHex(bytes);
}

export function generateSignedAssertionPreview(params: {
  email: string;
  uid: string;
  appName: string;
  protocol: string;
  scopes: string[];
  clientId: string;
}): string {
  const header = { alg: 'ES256', typ: 'JWT', kid: 'ks-zk-2026-01' };
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    iss: window.location.origin,
    sub: params.uid,
    aud: params.clientId,
    email: params.email,
    email_verified: true,
    amr: ['hwk', 'user_presence'],
    acr: 'urn:keystone:biometric:zero-knowledge',
    protocol: params.protocol,
    app: params.appName,
    scope: params.scopes.join(' '),
    iat: now,
    exp: now + 3600,
    zk_enc: 'AES-256-GCM',
    transport: 'TLS-1.3',
  };
  const b64u = (obj: object) =>
    btoa(JSON.stringify(obj)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return `${b64u(header)}.${b64u(payload)}.<ES256_DEVICE_SIGNATURE>`;
}
