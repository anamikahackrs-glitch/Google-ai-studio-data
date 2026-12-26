/**
 * /src/crypto/kmsProvider.ts
 * Unified Key Management Service (KMS) provider supporting:
 *   1. GCP Cloud KMS REST API (`GCP_KMS_KEY_RESOURCE` + IAM token or metadata server)
 *   2. Environment master key (`KMS_MASTER_KEY`, 32+ chars)
 *   3. Persistent single-node local key file (`.data/.kms-local-key`, mode 0600)
 *
 * Keeps zero external SDK dependencies and strictly pins Cloud KMS requests to
 * https://cloudkms.googleapis.com.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { envelopeEncrypt, envelopeDecrypt, type EnvelopeSealedData } from './engine.ts';

export type KmsProviderKind = 'gcp-cloud-kms' | 'env:KMS_MASTER_KEY' | 'local-file-kms';

export interface CloudKmsEnvelope {
  format: 'gcp-cloud-kms-v1';
  keyResource: string;
  wrappedDekB64: string;
  ivB64: string;
  ciphertextB64: string;
  sealedAt: string;
}

export type AnySealedEnvelope = EnvelopeSealedData | CloudKmsEnvelope;

export function isCloudKmsEnvelope(value: unknown): value is CloudKmsEnvelope {
  return (
    typeof value === 'object' &&
    value !== null &&
    (value as { format?: string }).format === 'gcp-cloud-kms-v1' &&
    typeof (value as { wrappedDekB64?: string }).wrappedDekB64 === 'string' &&
    typeof (value as { ciphertextB64?: string }).ciphertextB64 === 'string'
  );
}

const KMS_RESOURCE_RE =
  /^projects\/[a-z0-9-]+\/locations\/[a-z0-9-]+\/keyRings\/[a-zA-Z0-9_-]+\/cryptoKeys\/[a-zA-Z0-9_-]+$/;

export function isValidGcpKmsResource(resource: string): boolean {
  return KMS_RESOURCE_RE.test(resource.trim());
}

async function fetchGcpAccessToken(): Promise<string> {
  if (process.env.GCP_KMS_ACCESS_TOKEN?.trim()) {
    return process.env.GCP_KMS_ACCESS_TOKEN.trim();
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const res = await fetch(
      'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token',
      {
        headers: { 'Metadata-Flavor': 'Google' },
        signal: controller.signal,
      }
    );
    if (!res.ok) {
      throw new Error(`GCP metadata token request failed (HTTP ${res.status}).`);
    }
    const data = (await res.json()) as { access_token?: string };
    if (!data.access_token) {
      throw new Error('GCP metadata server returned no access_token.');
    }
    return data.access_token;
  } finally {
    clearTimeout(timer);
  }
}

export interface KmsProviderOptions {
  baseDir?: string;
  gcpKeyResource?: string;
  gcpAccessToken?: string;
  envMasterKey?: string;
  fetchImpl?: typeof fetch;
}

export class KmsProvider {
  private readonly baseDir: string;
  private readonly keyFilePath: string;
  private readonly gcpKeyResource: string;
  private readonly gcpAccessTokenOverride: string;
  private readonly envMasterKey: string;
  private readonly fetchImpl: typeof fetch;
  private localKek: CryptoKey | null = null;

  constructor(options?: KmsProviderOptions) {
    this.baseDir = path.resolve(options?.baseDir ?? path.join(process.cwd(), '.data'));
    const resolvedKey = path.resolve(this.baseDir, '.kms-local-key');
    if (!resolvedKey.startsWith(this.baseDir + path.sep)) {
      throw new Error('KMS local key path escapes base directory.');
    }
    this.keyFilePath = resolvedKey;
    this.gcpKeyResource = (options?.gcpKeyResource ?? process.env.GCP_KMS_KEY_RESOURCE ?? '').trim();
    this.gcpAccessTokenOverride = (
      options?.gcpAccessToken ??
      process.env.GCP_KMS_ACCESS_TOKEN ??
      ''
    ).trim();
    this.envMasterKey = options?.envMasterKey ?? process.env.KMS_MASTER_KEY ?? '';
    this.fetchImpl = options?.fetchImpl ?? fetch;
  }

  getKind(): KmsProviderKind {
    if (this.gcpKeyResource && isValidGcpKmsResource(this.gcpKeyResource)) {
      return 'gcp-cloud-kms';
    }
    if (this.envMasterKey.length >= 32) {
      return 'env:KMS_MASTER_KEY';
    }
    return 'local-file-kms';
  }

  getMetadata(): {
    provider: KmsProviderKind;
    gcpKeyConfigured: boolean;
    envMasterConfigured: boolean;
    localKeyFilePresent: boolean;
  } {
    return {
      provider: this.getKind(),
      gcpKeyConfigured: Boolean(this.gcpKeyResource && isValidGcpKmsResource(this.gcpKeyResource)),
      envMasterConfigured: this.envMasterKey.length >= 32,
      localKeyFilePresent: fs.existsSync(this.keyFilePath),
    };
  }

  private ensureDir(): void {
    if (!fs.existsSync(this.baseDir)) {
      fs.mkdirSync(this.baseDir, { recursive: true, mode: 0o700 });
    }
  }

  async getLocalKek(): Promise<CryptoKey> {
    if (this.localKek) return this.localKek;
    this.ensureDir();

    let rawKey: Buffer;
    if (this.envMasterKey.length >= 32) {
      rawKey = crypto.createHash('sha256').update(this.envMasterKey, 'utf8').digest();
    } else if (fs.existsSync(this.keyFilePath)) {
      const hex = fs.readFileSync(this.keyFilePath, 'utf8').trim();
      if (!/^[0-9a-f]{64}$/i.test(hex)) {
        throw new Error('Corrupted local KMS key file.');
      }
      rawKey = Buffer.from(hex, 'hex');
    } else {
      rawKey = crypto.randomBytes(32);
      fs.writeFileSync(this.keyFilePath, rawKey.toString('hex'), { mode: 0o600 });
    }

    const keyBuf = new ArrayBuffer(32);
    new Uint8Array(keyBuf).set(rawKey);
    this.localKek = await crypto.subtle.importKey(
      'raw',
      keyBuf,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
    return this.localKek;
  }

  private async getGcpToken(): Promise<string> {
    if (this.gcpAccessTokenOverride) return this.gcpAccessTokenOverride;
    return fetchGcpAccessToken();
  }

  async seal(plaintext: string): Promise<AnySealedEnvelope> {
    if (this.getKind() === 'gcp-cloud-kms') {
      const dek = crypto.randomBytes(32);
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
      const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
      const authTag = cipher.getAuthTag();

      const token = await this.getGcpToken();
      const endpoint = `https://cloudkms.googleapis.com/v1/${this.gcpKeyResource}:encrypt`;
      const res = await this.fetchImpl(endpoint, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ plaintext: dek.toString('base64') }),
      });
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(`GCP Cloud KMS encrypt failed (HTTP ${res.status}): ${text.slice(0, 180)}`);
      }
      const data = (await res.json()) as { ciphertext?: string };
      if (!data.ciphertext) {
        throw new Error('GCP Cloud KMS encrypt response missing ciphertext.');
      }

      return {
        format: 'gcp-cloud-kms-v1',
        keyResource: this.gcpKeyResource,
        wrappedDekB64: data.ciphertext,
        ivB64: iv.toString('base64'),
        ciphertextB64: Buffer.concat([ciphertext, authTag]).toString('base64'),
        sealedAt: new Date().toISOString(),
      };
    }

    const kek = await this.getLocalKek();
    const label = this.getKind() === 'env:KMS_MASTER_KEY' ? 'kms-env-v1' : 'kms-local-v1';
    return envelopeEncrypt(plaintext, kek, label);
  }

  async unseal(envelope: AnySealedEnvelope): Promise<string> {
    if (isCloudKmsEnvelope(envelope)) {
      if (!isValidGcpKmsResource(envelope.keyResource)) {
        throw new Error('Invalid GCP Cloud KMS key resource in sealed envelope.');
      }
      const token = await this.getGcpToken();
      const endpoint = `https://cloudkms.googleapis.com/v1/${envelope.keyResource}:decrypt`;
      const res = await this.fetchImpl(endpoint, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ ciphertext: envelope.wrappedDekB64 }),
      });
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(`GCP Cloud KMS decrypt failed (HTTP ${res.status}): ${text.slice(0, 180)}`);
      }
      const data = (await res.json()) as { plaintext?: string };
      if (!data.plaintext) {
        throw new Error('GCP Cloud KMS decrypt response missing plaintext DEK.');
      }
      const dek = Buffer.from(data.plaintext, 'base64');
      const iv = Buffer.from(envelope.ivB64, 'base64');
      const combined = Buffer.from(envelope.ciphertextB64, 'base64');
      const authTag = combined.subarray(combined.length - 16);
      const ciphertext = combined.subarray(0, combined.length - 16);

      const decipher = crypto.createDecipheriv('aes-256-gcm', dek, iv);
      decipher.setAuthTag(authTag);
      const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      return decrypted.toString('utf8');
    }

    const kek = await this.getLocalKek();
    return envelopeDecrypt(envelope, kek);
  }
}
