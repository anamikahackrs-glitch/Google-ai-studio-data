/**
 * /src/auth-idp/persistentStore.ts
 * Disk-backed, AES-256-GCM envelope-encrypted server state store.
 * Persists IdP ES256/Ed25519 keys, API key hashes, passkey public keys, OAuth clients,
 * token revocations, threat alerts, webhook config, compliance reports, and hash-chained audit logs.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { KmsProvider, type AnySealedEnvelope, type KmsProviderKind } from '../crypto/kmsProvider.ts';
import type { RegisteredApiKey } from './apiKeys.ts';
import type { PasskeyCredentialRecord } from './passkey.ts';
import type { ImmutableAuditRecord } from '../compliance/auditLedger.ts';
import type { SecurityAlertEvent } from '../threat-ai/middleware.ts';
import type { WeeklyComplianceReport } from '../compliance/governance.ts';
import type { RefreshTokenRecord } from './oauth.ts';

export interface RegisteredOAuthClient {
  clientId: string;
  name: string;
  redirectUris: string[];
  allowedScopes: string[];
  ownerUid: string;
  createdAt: string;
}

export interface WebhookConfig {
  url: string;
  emailRelayUrl?: string;
  alertEmail?: string;
  enabled: boolean;
  updatedAt: string;
}

export interface PersistedKeystoneState {
  version: 1;
  idpEs256KeyPair?: { publicJwk: JsonWebKey; privateJwk: JsonWebKey };
  pasetoEd25519KeyPair?: { publicJwk: JsonWebKey; privateJwk: JsonWebKey };
  webhookSigningSecret: string;
  apiKeys: RegisteredApiKey[];
  passkeys: PasskeyCredentialRecord[];
  oauthClients: RegisteredOAuthClient[];
  revokedJtis: string[];
  revokedSubjects: Record<string, number>;
  refreshTokens: RefreshTokenRecord[];
  revokedFamilies: string[];
  auditEntries: ImmutableAuditRecord[];
  threatAlerts: SecurityAlertEvent[];
  webhookConfig: WebhookConfig;
  complianceReports: {
    id: string;
    generatedAt: string;
    signature: string;
    report: WeeklyComplianceReport;
  }[];
  lastComplianceReportAt: string | null;
  userRoleKeys: Record<string, string[]>;
}

export class EncryptedPersistentStore {
  private readonly baseDir: string;
  private readonly storePath: string;
  private readonly kmsProvider: KmsProvider;
  private writeChain: Promise<void> = Promise.resolve();

  constructor(options?: { baseDir?: string; fileName?: string; kmsProvider?: KmsProvider }) {
    this.baseDir = path.resolve(options?.baseDir ?? path.join(process.cwd(), '.data'));
    const fileName = options?.fileName ?? 'keystone-store.enc.json';
    const resolvedStore = path.resolve(this.baseDir, fileName);
    if (!resolvedStore.startsWith(this.baseDir + path.sep)) {
      throw new Error('Store path escapes base directory.');
    }
    this.storePath = resolvedStore;
    this.kmsProvider = options?.kmsProvider ?? new KmsProvider({ baseDir: this.baseDir });
  }

  private ensureDir(): void {
    if (!fs.existsSync(this.baseDir)) {
      fs.mkdirSync(this.baseDir, { recursive: true, mode: 0o700 });
    }
  }

  getKmsProvider(): KmsProvider {
    return this.kmsProvider;
  }

  async getKek(): Promise<CryptoKey> {
    return this.kmsProvider.getLocalKek();
  }

  defaultState(): PersistedKeystoneState {
    return {
      version: 1,
      webhookSigningSecret:
        process.env.WEBHOOK_SIGNING_SECRET || crypto.randomBytes(32).toString('hex'),
      apiKeys: [],
      passkeys: [],
      oauthClients: [
        {
          clientId: 'demo-partner-app',
          name: 'Keystone Partner Demo',
          redirectUris: ['https://app.example.com/callback', 'https://localhost:3000/callback'],
          allowedScopes: ['openid', 'profile', 'email', 'apps:connect', 'offline_access'],
          ownerUid: 'system',
          createdAt: new Date().toISOString(),
        },
      ],
      revokedJtis: [],
      revokedSubjects: {},
      refreshTokens: [],
      revokedFamilies: [],
      auditEntries: [],
      threatAlerts: [],
      webhookConfig: {
        url: '',
        emailRelayUrl: process.env.ALERT_EMAIL_WEBHOOK_URL || '',
        alertEmail: '',
        enabled: false,
        updatedAt: new Date().toISOString(),
      },
      complianceReports: [],
      lastComplianceReportAt: null,
      userRoleKeys: {},
    };
  }

  async load(): Promise<PersistedKeystoneState> {
    this.ensureDir();
    if (!fs.existsSync(this.storePath)) {
      const fresh = this.defaultState();
      await this.save(fresh);
      return fresh;
    }
    const raw = JSON.parse(fs.readFileSync(this.storePath, 'utf8')) as AnySealedEnvelope;
    const json = await this.kmsProvider.unseal(raw);
    const parsed = JSON.parse(json) as Partial<PersistedKeystoneState>;
    const defaults = this.defaultState();
    return {
      ...defaults,
      ...parsed,
      webhookSigningSecret:
        process.env.WEBHOOK_SIGNING_SECRET || parsed.webhookSigningSecret || defaults.webhookSigningSecret,
      webhookConfig: {
        ...defaults.webhookConfig,
        ...(parsed.webhookConfig ?? {}),
      },
    };
  }

  async save(state: PersistedKeystoneState): Promise<void> {
    this.writeChain = this.writeChain.then(async () => {
      this.ensureDir();
      const sealed = await this.kmsProvider.seal(JSON.stringify(state));
      const tmpPath = `${this.storePath}.tmp.${process.pid}.${Date.now()}`;
      fs.writeFileSync(tmpPath, JSON.stringify(sealed, null, 2), { mode: 0o600 });
      fs.renameSync(tmpPath, this.storePath);
    });
    return this.writeChain;
  }

  getKeySource(): KmsProviderKind {
    return this.kmsProvider.getKind();
  }
}
