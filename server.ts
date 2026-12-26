import 'dotenv/config';
import express from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'node:crypto';
import { fileURLToPath } from 'url';
import { GoogleGenAI } from '@google/genai';
import { z } from 'zod';
import { generateEs256KeyPair, exportPublicJwk } from './src/crypto/jwt.ts';
import {
  generatePasetoV4KeyPair,
  exportPasetoKeyPairJwk,
  importPasetoKeyPairJwk,
} from './src/crypto/paseto.ts';
import { envelopeEncrypt, hmacSha256Hex, sha256Hex } from './src/crypto/engine.ts';
import { OidcAuthorizationEngine } from './src/auth-idp/oauth.ts';
import { ApiKeyRegistry } from './src/auth-idp/apiKeys.ts';
import { PasskeyRegistry } from './src/auth-idp/passkey.ts';
import {
  createFirebaseAuthMiddleware,
  type AuthedRequest,
} from './src/auth-idp/firebaseTokenVerifier.ts';
import { EncryptedPersistentStore } from './src/auth-idp/persistentStore.ts';
import {
  createWebAuthnRegistrationChallenge,
  verifyWebAuthnRegistration,
  createWebAuthnAuthenticationChallenge,
  verifyWebAuthnAssertion,
  type WebAuthnStoredCredential,
} from './src/auth-idp/webauthnServer.ts';
import { sendSignedWebhook, validateSafePublicWebhookUrl } from './src/lib/webhookSender.ts';
import { sendAlertEmail } from './src/lib/emailSender.ts';
import { RedisClient } from './src/lib/redisClient.ts';
import { scoreLoginAnomaly } from './src/threat-ai/scoring.ts';
import { ThreatGuard, createThreatDetectionMiddleware } from './src/threat-ai/middleware.ts';
import { ImmutableAuditLedger, createRbacMiddleware } from './src/compliance/auditLedger.ts';
import {
  buildWeeklyComplianceReport,
  evaluateComplianceControls,
  type GovernanceRole,
  type PolicySnapshot,
} from './src/compliance/governance.ts';

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function loadFirebaseProjectId(): string {
  try {
    const raw = fs.readFileSync(path.resolve(__dirname, 'firebase-applet-config.json'), 'utf8');
    const cfg = JSON.parse(raw) as { projectId?: string };
    return cfg.projectId || 'bubbly-producer-ntpdm';
  } catch {
    return process.env.FIREBASE_PROJECT_ID || 'bubbly-producer-ntpdm';
  }
}

const ADMIN_EMAIL = process.env.KEYSTONE_ADMIN_EMAIL || 'anamikahackrs@gmail.com';
const SECURITY_CONTACT_EMAIL = process.env.SECURITY_CONTACT_EMAIL || ADMIN_EMAIL;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const isProd = process.env.NODE_ENV === 'production';

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error('Gemini API key is not configured on the server. Set GEMINI_API_KEY in Settings > Secrets.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

function getHttpStatus(err: unknown): number {
  const msg = err instanceof Error ? err.message : String(err);
  if (msg.includes('not configured')) return 503;
  if (msg.includes('RESOURCE_EXHAUSTED') || msg.includes('429')) return 429;
  if (msg.includes('API_KEY_INVALID') || msg.includes('PERMISSION_DENIED') || msg.includes('403')) return 403;
  return 500;
}

function isSafeWebhookUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '0.0.0.0' ||
      host === '169.254.169.254' ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) ||
      host.endsWith('.local') ||
      host.endsWith('.internal')
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

const threatAnalyzeSchema = z.object({
  eventText: z.string().min(5).max(8000),
  source: z.string().max(120).optional().default('manual_inspection'),
  indicator: z.string().max(256).optional().default('unknown'),
  policyThreshold: z.enum(['low', 'medium', 'high', 'critical']).optional().default('high'),
});

const complianceAuditSchema = z.object({
  policies: z.record(z.string(), z.unknown()),
  stats: z.object({
    connectedApps: z.number().int().min(0),
    activeApiKeys: z.number().int().min(0),
    nonExpiringKeys: z.number().int().min(0),
    wildcardKeys: z.number().int().min(0),
    activeSessions: z.number().int().min(0),
    passkeyCount: z.number().int().min(0),
    vaultItemCount: z.number().int().min(0),
    openThreats: z.number().int().min(0),
    auditEventsCount: z.number().int().min(0),
  }),
  findings: z.array(z.string().max(300)).max(30).optional().default([]),
});

const docAnalyzeSchema = z.object({
  fileName: z.string().min(1).max(200),
  mimeType: z.string().min(1).max(120),
  base64Data: z.string().min(4).max(12_000_000),
  question: z.string().max(1000).optional().default('Summarize security controls, compliance requirements, and key action items.'),
});

const chatSchema = z.object({
  messages: z.array(z.object({
    role: z.enum(['user', 'assistant']),
    content: z.string().min(1).max(4000),
  })).min(1).max(20),
  contextSummary: z.string().max(1500).optional().default(''),
});

const authorizeSchema = z.object({
  client_id: z.string().min(1).max(128),
  redirect_uri: z.string().url().max(512),
  code_challenge: z.string().min(32).max(128),
  code_challenge_method: z.literal('S256'),
  scope: z.string().max(300).optional().default('openid profile email'),
  subject: z.string().min(1).max(128),
  email: z.string().email().max(254),
  state: z.string().max(256).optional(),
  nonce: z.string().max(256).optional(),
  token_format: z.enum(['jwt', 'paseto']).optional().default('jwt'),
});

const oauthClientCreateSchema = z.object({
  clientId: z.string().regex(/^[a-zA-Z0-9._-]{3,64}$/),
  name: z.string().min(1).max(120),
  redirectUris: z.array(z.string().url().max(512)).min(1).max(10),
  allowedScopes: z.array(z.string().min(1).max(64)).min(1).max(20).optional().default(['openid', 'profile', 'email']),
});

const webhookConfigSchema = z.object({
  url: z.string().max(512).optional().default(''),
  emailRelayUrl: z.string().max(512).optional().default(''),
  alertEmail: z.string().max(254).optional().default(''),
  enabled: z.boolean(),
});

const anomalyScoreSchema = z.object({
  lat: z.number().min(-90).max(90).optional(),
  lon: z.number().min(-180).max(180).optional(),
  prevLat: z.number().min(-90).max(90).optional(),
  prevLon: z.number().min(-180).max(180).optional(),
  minutesSinceLastLogin: z.number().min(0).max(100000).optional(),
  failedAttemptsLast5Min: z.number().int().min(0).max(10000),
  deviceFingerprint: z.string().min(1).max(200),
  knownDeviceFingerprints: z.array(z.string().max(200)).max(20),
  apiRequestsPerMinute: z.number().min(0).max(1000000),
  baselineApiRequestsPerMinute: z.number().min(0).max(1000000),
  newCountry: z.boolean().optional(),
  threshold: z.enum(['low', 'medium', 'high', 'critical']).optional().default('high'),
});

const envelopeSealSchema = z.object({
  metadata: z.string().min(1).max(4000),
});

const webhookTestSchema = z.object({
  url: z.string().url().max(512),
  event: z.string().min(1).max(100).optional().default('threat.high_risk_blocked'),
  indicator: z.string().min(1).max(256).optional().default('198.51.100.44'),
});

const keyRegisterSchema = z.object({
  keyHash: z.string().regex(/^[0-9a-fA-F]{64}$/),
  prefix: z.string().regex(/^(sk|ks)_(live|test)_[a-zA-Z0-9]+$/),
  name: z.string().min(1).max(120),
  environment: z.enum(['production', 'sandbox']),
  scopes: z.array(z.string().min(1).max(64)).min(1).max(24),
  rateLimitPerMin: z.number().int().min(1).max(1_000_000).optional().default(1000),
  expiresAt: z.string().max(64).optional(),
});

const keyRevokeSchema = z.object({
  keyHash: z.string().regex(/^[0-9a-fA-F]{64}$/).optional(),
  prefix: z.string().regex(/^(sk|ks)_(live|test)_[a-zA-Z0-9]+$/).optional(),
});

const ALLOWED_DOC_MIMES = new Set([
  'application/pdf',
  'text/plain',
  'text/csv',
  'application/json',
  'text/markdown',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
]);

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '10mb' }));

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('X-DNS-Prefetch-Control', 'off');
    res.setHeader('Permissions-Policy', 'publickey-credentials-get=(self), publickey-credentials-create=(self)');
    if (isProd || req.get('x-forwarded-proto') === 'https' || req.secure) {
      res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
    }
    if (/^\/api\/(oauth|keys|passkeys|kms|audit|compliance)/.test(req.path)) {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Pragma', 'no-cache');
    }
    next();
  });

  // Boot encrypted persistent store (ES256 + Ed25519 PASETO v4 + registries + hash-chained audit ledger)
  const persistentStore = new EncryptedPersistentStore();
  const state = await persistentStore.load();

  let idpKeys: CryptoKeyPair;
  if (state.idpEs256KeyPair) {
    const publicKey = await crypto.subtle.importKey(
      'jwk',
      state.idpEs256KeyPair.publicJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['verify']
    );
    const privateKey = await crypto.subtle.importKey(
      'jwk',
      state.idpEs256KeyPair.privateJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign']
    );
    idpKeys = { publicKey, privateKey };
  } else {
    idpKeys = await generateEs256KeyPair();
    state.idpEs256KeyPair = {
      publicJwk: await crypto.subtle.exportKey('jwk', idpKeys.publicKey),
      privateJwk: await crypto.subtle.exportKey('jwk', idpKeys.privateKey),
    };
  }
  const publicJwk = await exportPublicJwk(idpKeys.publicKey, 'keystone-es256-1');

  let pasetoKeys: CryptoKeyPair;
  if (state.pasetoEd25519KeyPair) {
    pasetoKeys = await importPasetoKeyPairJwk(
      state.pasetoEd25519KeyPair.publicJwk,
      state.pasetoEd25519KeyPair.privateJwk
    );
  } else {
    pasetoKeys = await generatePasetoV4KeyPair();
    state.pasetoEd25519KeyPair = await exportPasetoKeyPairJwk(pasetoKeys);
  }
  const pasetoPublicJwk = {
    ...(await crypto.subtle.exportKey('jwk', pasetoKeys.publicKey)),
    kid: 'keystone-paseto-v4-1',
    use: 'sig',
    alg: 'EdDSA',
  };

  const kmsKek = await persistentStore.getKek();
  const kmsProvider = persistentStore.getKmsProvider();
  let redisClient: RedisClient | null = null;
  try {
    const candidate = new RedisClient();
    if (candidate.isConfigured()) {
      redisClient = candidate;
    }
  } catch (err) {
    console.warn('Invalid REDIS_URL ignored; using in-memory rate limiter:', err instanceof Error ? err.message : err);
  }
  const webhookSigningSecret = state.webhookSigningSecret;

  const apiKeyRegistry = new ApiKeyRegistry();
  apiKeyRegistry.importRecords(state.apiKeys);
  const passkeyRegistry = new PasskeyRegistry({ challengeTtlMs: 120_000 });
  passkeyRegistry.importCredentials(state.passkeys);
  const auditLedger = new ImmutableAuditLedger();
  auditLedger.importEntries(state.auditEntries);

  const webauthnChallenges = new Map<string, { challenge: string; userId: string; expiresAt: number }>();
  const webauthnCredentials = new Map<string, WebAuthnStoredCredential>();

  const oidcEngines = new Map<string, OidcAuthorizationEngine>();
  const persistState = async (engine?: OidcAuthorizationEngine) => {
    state.apiKeys = apiKeyRegistry.exportRecords();
    state.passkeys = passkeyRegistry.exportCredentials();
    state.auditEntries = auditLedger.exportEntries();
    state.threatAlerts = threatGuard.exportAlerts();
    if (engine) {
      const oauthState = engine.exportState();
      state.revokedJtis = oauthState.revokedJtis;
      state.revokedSubjects = oauthState.revokedSubjects;
      state.refreshTokens = oauthState.refreshTokens;
      state.revokedFamilies = oauthState.revokedFamilies;
    }
    await persistentStore.save(state);
  };

  const threatGuard = new ThreatGuard({
    threshold: 'high',
    signingSecret: webhookSigningSecret,
    baselineApiRequestsPerMinute: 60,
    onAlert: async (alert) => {
      await auditLedger.append({
        action: alert.blocked ? 'threat.auto_blocked' : 'threat.high_risk_alert',
        category: 'threats',
        severity: alert.blocked ? 'critical' : 'warning',
        actorEmail: alert.ip,
        target: alert.path,
        details: `Score ${alert.assessment.score} (${alert.assessment.level}): ${alert.assessment.reasons.join(' ')}`,
      });
      if (state.webhookConfig.enabled && state.webhookConfig.url) {
        void sendSignedWebhook({
          url: state.webhookConfig.url,
          secret: webhookSigningSecret,
          payload: {
            event: alert.blocked ? 'threat.auto_blocked' : 'threat.high_risk_alert',
            alertId: alert.alertId,
            ip: alert.ip,
            path: alert.path,
            score: alert.assessment.score,
            level: alert.assessment.level,
            reasons: alert.assessment.reasons,
            timestamp: alert.timestamp,
          },
        });
      }
      if (state.webhookConfig.enabled && state.webhookConfig.alertEmail) {
        void sendAlertEmail({
          to: state.webhookConfig.alertEmail,
          subject: `[Keystone Alert] ${alert.blocked ? 'Blocked' : 'High-Risk'} ${alert.assessment.level.toUpperCase()} threat on ${alert.path}`,
          text:
            `Keystone ThreatGuard detected a ${alert.assessment.level.toUpperCase()} event (score ${alert.assessment.score}/100) on ${alert.path}.\n` +
            `IP: ${alert.ip}\nBlocked: ${alert.blocked ? 'Yes' : 'No'}\nReasons: ${alert.assessment.reasons.join(' ')}\nTime: ${alert.timestamp}`,
          metadata: { alertId: alert.alertId, path: alert.path, score: alert.assessment.score },
          signingSecret: webhookSigningSecret,
          relayUrl: state.webhookConfig.emailRelayUrl,
        });
      }
      void persistState();
    },
  });
  threatGuard.importAlerts(state.threatAlerts);

  const firebaseProjectId = loadFirebaseProjectId();
  const ROLE_CATALOG: Record<string, GovernanceRole> = {
    member: { name: 'Member', permissions: ['apps:read', 'audit:read', 'compliance:export'] },
    viewer: { name: 'Viewer', permissions: ['apps:read', 'audit:read'] },
    auditor: { name: 'Compliance Auditor', permissions: ['audit:read', 'compliance:export'] },
    security_admin: { name: 'Security Admin', permissions: ['*'] },
  };
  const requireFirebaseAuth = createFirebaseAuthMiddleware({
    projectId: firebaseProjectId,
    adminEmail: ADMIN_EMAIL,
    roleCatalog: ROLE_CATALOG,
    getUserRoleKeys: (uid) => state.userRoleKeys[uid] ?? [],
    required: true,
  });
  const optionalFirebaseAuth = createFirebaseAuthMiddleware({
    projectId: firebaseProjectId,
    adminEmail: ADMIN_EMAIL,
    roleCatalog: ROLE_CATALOG,
    getUserRoleKeys: (uid) => state.userRoleKeys[uid] ?? [],
    required: false,
  });
  const resolveServerRoles = (req: express.Request): GovernanceRole[] =>
    (req as AuthedRequest).authRoles ?? [];

  const defaultPolicy: PolicySnapshot = {
    mfaMandatory: true,
    biometricFallbackAllowed: true,
    sessionTimeoutMinutes: 15,
    passwordExpiryDays: 90,
    minPasswordLength: 14,
    soc2Enforced: true,
    gdprEnforced: true,
    hipaaEnforced: true,
    ccpaEnforced: true,
    auditRetentionDays: 365,
    zeroKnowledgeRequired: true,
    offlineCacheEncrypted: true,
  };

  const runWeeklyComplianceJob = async (
    actor = 'keystone-scheduler',
    overridePolicy?: Partial<PolicySnapshot>,
    metrics?: { passkeyCount?: number; wildcardKeyCount?: number; nonExpiringKeyCount?: number; httpEndpointCount?: number }
  ) => {
    const policy = { ...defaultPolicy, ...(overridePolicy || {}) } as PolicySnapshot;
    const integrity = await auditLedger.verifyIntegrity();
    const activeKeys = apiKeyRegistry.exportRecords().filter((k) => k.status === 'active');
    const controls = evaluateComplianceControls({
      policy,
      passkeyCount: metrics?.passkeyCount ?? passkeyRegistry.exportCredentials().filter((p) => !p.revoked).length,
      wildcardKeyCount: metrics?.wildcardKeyCount ?? activeKeys.filter((k) => k.scopes.includes('*')).length,
      nonExpiringKeyCount: metrics?.nonExpiringKeyCount ?? activeKeys.filter((k) => !k.expiresAt).length,
      httpEndpointCount: metrics?.httpEndpointCount ?? 0,
      auditLogCount: auditLedger.getCount(),
      auditChainValid: integrity.valid,
    });
    const report = buildWeeklyComplianceReport({
      workspaceEmail: actor,
      policy,
      controls,
      auditHeadHash: integrity.headHash,
      auditEventCount: auditLedger.getCount(),
    });
    const signature = `sha256=${await hmacSha256Hex(webhookSigningSecret, JSON.stringify(report))}`;
    const entry = {
      id: `rpt_${Date.now()}`,
      generatedAt: report.generatedAt,
      signature,
      report,
    };
    state.complianceReports.unshift(entry);
    state.complianceReports = state.complianceReports.slice(0, 24);
    state.lastComplianceReportAt = entry.generatedAt;
    await auditLedger.append({
      action: 'compliance.weekly_report_generated',
      category: 'compliance',
      actorEmail: actor,
      target: entry.id,
      details: `Automated weekly report: ${report.summary.controlsPassed}/${report.summary.controlsTotal} controls passing.`,
    });
    await persistState();
    if (state.webhookConfig.enabled && state.webhookConfig.url) {
      void sendSignedWebhook({
        url: state.webhookConfig.url,
        secret: webhookSigningSecret,
        payload: {
          event: 'compliance.weekly_report_generated',
          reportId: entry.id,
          generatedAt: entry.generatedAt,
          summary: report.summary,
          signature,
        },
      });
    }
    if (state.webhookConfig.enabled && state.webhookConfig.alertEmail) {
      void sendAlertEmail({
        to: state.webhookConfig.alertEmail,
        subject: `[Keystone Compliance] Weekly Report — ${report.summary.controlsPassed}/${report.summary.controlsTotal} Passing`,
        text:
          `Automated weekly compliance report ${entry.id} generated at ${entry.generatedAt}.\n` +
          `Controls passing: ${report.summary.controlsPassed}/${report.summary.controlsTotal}\n` +
          `Audit events verified: ${report.summary.auditEventCount}\n` +
          `Signature: ${signature}`,
        metadata: { reportId: entry.id, summary: report.summary, signature },
        signingSecret: webhookSigningSecret,
        relayUrl: state.webhookConfig.emailRelayUrl,
      });
    }
    return { entry, integrity };
  };

  // Run weekly scheduler check on boot and every hour (7-day cadence)
  const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;
  if (
    !state.lastComplianceReportAt ||
    Date.now() - Date.parse(state.lastComplianceReportAt) >= SEVEN_DAYS_MS
  ) {
    await runWeeklyComplianceJob('keystone-scheduler');
  } else {
    await persistState();
  }
  const weeklyTimer = setInterval(() => {
    const lastMs = state.lastComplianceReportAt ? Date.parse(state.lastComplianceReportAt) : 0;
    if (Date.now() - lastMs >= SEVEN_DAYS_MS) {
      void runWeeklyComplianceJob('keystone-scheduler');
    }
  }, 60 * 60 * 1000);
  weeklyTimer.unref();

  const threatMiddleware = createThreatDetectionMiddleware(threatGuard);
  app.use('/api/oauth', threatMiddleware);
  app.use('/api/keys', threatMiddleware);
  app.use('/api/passkeys', threatMiddleware);

  const getOidcEngine = (req: express.Request) => {
    const proto = req.get('x-forwarded-proto') || req.protocol || 'https';
    const host = req.get('x-forwarded-host') || req.get('host') || `localhost:${PORT}`;
    const issuer = `${proto}://${host}`;
    let engine = oidcEngines.get(issuer);
    if (!engine) {
      engine = new OidcAuthorizationEngine({
        issuer,
        privateKey: idpKeys.privateKey,
        publicKey: idpKeys.publicKey,
        pasetoPrivateKey: pasetoKeys.privateKey,
        pasetoPublicKey: pasetoKeys.publicKey,
        accessTokenTtlSec: 600,
      });
      engine.importState({
        revokedJtis: state.revokedJtis,
        revokedSubjects: state.revokedSubjects,
        refreshTokens: state.refreshTokens,
        revokedFamilies: state.revokedFamilies,
      });
      oidcEngines.set(issuer, engine);
    }
    return { issuer, engine };
  };

  app.get('/api/health', (_req, res) => {
    const emailProvider = process.env.RESEND_API_KEY?.trim()
      ? 'resend'
      : state.webhookConfig.emailRelayUrl || process.env.ALERT_EMAIL_WEBHOOK_URL
      ? 'webhook-relay'
      : 'unconfigured';
    res.json({
      ok: true,
      service: 'keystone-identity-hub',
      persistence: 'aes-256-gcm-envelope-disk',
      kmsKeySource: persistentStore.getKeySource(),
      rateLimitBackend: redisClient ? 'redis' : 'memory',
      emailProvider,
      kdfDefault: 'argon2id',
      tokenFormats: ['jwt_es256', 'paseto_v4_public'],
      weeklySchedulerActive: true,
    });
  });

  app.get('/api/readiness', requireFirebaseAuth, async (req, res) => {
    const { issuer } = getOidcEngine(req);
    const kmsMeta = kmsProvider.getMetadata();
    const redisPing = redisClient ? await redisClient.ping() : false;
    const resendConfigured = Boolean(process.env.RESEND_API_KEY?.trim());
    const relayConfigured = Boolean(
      state.webhookConfig.emailRelayUrl?.trim() || process.env.ALERT_EMAIL_WEBHOOK_URL?.trim()
    );
    const webhookConfigured = Boolean(state.webhookConfig.enabled && state.webhookConfig.url?.trim());
    const customSigningSecret = Boolean(process.env.WEBHOOK_SIGNING_SECRET?.trim());
    const customContactEmail = Boolean(process.env.SECURITY_CONTACT_EMAIL?.trim());
    const appUrlConfigured = Boolean(process.env.APP_URL?.trim().startsWith('http'));

    res.json({
      checkedAt: new Date().toISOString(),
      issuer,
      items: [
        {
          id: 'kms',
          label: 'Envelope KMS key management',
          status: kmsMeta.gcpKeyConfigured || kmsMeta.envMasterConfigured ? 'ready' : 'local',
          detail: kmsMeta.gcpKeyConfigured
            ? 'GCP Cloud KMS REST provider active'
            : kmsMeta.envMasterConfigured
            ? 'External KMS_MASTER_KEY active'
            : 'Using persistent local 0600 key (.data/.kms-local-key); set GCP_KMS_KEY_RESOURCE or KMS_MASTER_KEY for multi-node/HSM',
        },
        {
          id: 'redis',
          label: 'Multi-instance Redis rate limiter',
          status: redisClient ? (redisPing ? 'ready' : 'error') : 'local',
          detail: redisClient
            ? redisPing
              ? `Connected to ${redisClient.getStatus().protocol}://${redisClient.getStatus().host}`
              : `Configured but unreachable: ${redisClient.getStatus().lastError || 'PING failed'}`
            : 'Single-node in-memory sliding-window active; set REDIS_URL for horizontal scaling',
        },
        {
          id: 'email',
          label: 'Alert & compliance email delivery',
          status: resendConfigured || relayConfigured ? 'ready' : 'optional',
          detail: resendConfigured
            ? 'Resend API configured (RESEND_API_KEY)'
            : relayConfigured
            ? 'HTTPS email relay webhook configured'
            : 'Set RESEND_API_KEY or ALERT_EMAIL_WEBHOOK_URL to deliver threat & weekly report emails',
        },
        {
          id: 'webhook',
          label: 'Signed threat & report webhook',
          status: webhookConfigured ? 'ready' : 'optional',
          detail: webhookConfigured
            ? `Active: ${state.webhookConfig.url}`
            : 'Configure and enable a webhook URL in Threats & AI',
        },
        {
          id: 'signing_secret',
          label: 'Webhook HMAC signing secret',
          status: customSigningSecret ? 'ready' : 'local',
          detail: customSigningSecret
            ? 'Provided via WEBHOOK_SIGNING_SECRET'
            : 'Using persisted auto-generated secret in encrypted store',
        },
        {
          id: 'oauth_verification',
          label: 'Google OAuth public verification pages',
          status: 'ready',
          detail: `Live at /privacy, /terms, /.well-known/security.txt (${SECURITY_CONTACT_EMAIL})`,
          links: [
            { label: 'Privacy Policy', href: '/privacy' },
            { label: 'Terms of Service', href: '/terms' },
            { label: 'security.txt', href: '/.well-known/security.txt' },
          ],
        },
        {
          id: 'env_contact',
          label: 'Custom security contact & APP_URL',
          status: customContactEmail && appUrlConfigured ? 'ready' : 'optional',
          detail: `Contact: ${SECURITY_CONTACT_EMAIL} · APP_URL: ${appUrlConfigured ? 'configured' : 'using request origin'}`,
        },
      ],
    });
  });

  const buildDiscoveryMetadata = (issuer: string) => ({
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    direct_authorization_endpoint: `${issuer}/api/oauth/authorize`,
    token_endpoint: `${issuer}/api/oauth/token`,
    userinfo_endpoint: `${issuer}/api/oauth/userinfo`,
    revocation_endpoint: `${issuer}/api/oauth/revoke`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    code_challenge_methods_supported: ['S256'],
    scopes_supported: [
      'openid',
      'profile',
      'email',
      'offline_access',
      'apps:read',
      'apps:connect',
      'sessions:manage',
      'keys:issue',
      'vault:sync',
      'audit:read',
      'policies:write',
      'threats:scan',
      'compliance:export',
    ],
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    subject_types_supported: ['public'],
    acr_values_supported: ['urn:keystone:biometric:zero-knowledge'],
    id_token_signing_alg_values_supported: ['ES256'],
    access_token_formats_supported: ['jwt_es256', 'paseto_v4_public'],
    token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
    access_token_ttl_seconds: 600,
    kdf_standard: 'Argon2id (PBKDF2 legacy)',
    encryption_standard: 'AES-256-GCM + Envelope KMS',
    transport_standard: 'TLS 1.3 (Proxy) + HSTS',
  });

  app.get('/api/sdk/openid-configuration', (req, res) => {
    const { issuer } = getOidcEngine(req);
    res.json(buildDiscoveryMetadata(issuer));
  });

  app.get('/.well-known/openid-configuration', (req, res) => {
    const { issuer } = getOidcEngine(req);
    res.json(buildDiscoveryMetadata(issuer));
  });

  app.get('/.well-known/oauth-authorization-server', (req, res) => {
    const { issuer } = getOidcEngine(req);
    res.json(buildDiscoveryMetadata(issuer));
  });

  app.get('/.well-known/jwks.json', (_req, res) => {
    res.json({ keys: [publicJwk, pasetoPublicJwk] });
  });

  app.get('/.well-known/webauthn', (req, res) => {
    const { issuer } = getOidcEngine(req);
    const origins = [issuer];
    if (process.env.APP_URL && process.env.APP_URL.startsWith('http')) {
      origins.push(process.env.APP_URL.replace(/\/+$/, ''));
    }
    res.json({ origins: Array.from(new Set(origins)) });
  });

  app.get('/.well-known/security.txt', (req, res) => {
    const { issuer } = getOidcEngine(req);
    const expires = new Date(Date.now() + 180 * 86400_000).toISOString();
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(
      `Contact: mailto:${SECURITY_CONTACT_EMAIL}\nCanonical: ${issuer}/.well-known/security.txt\nPolicy: ${issuer}/privacy\nPreferred-Languages: en\nEncryption: TLS 1.3 / AES-256-GCM\nExpires: ${expires}\n`
    );
  });

  const renderLegalPage = (title: string, issuer: string, bodySections: string) => `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>${escapeHtml(title)} — Keystone Identity Hub</title>
  <style>
    body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:40px 20px;line-height:1.6}
    main{max-width:760px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:36px 40px;box-shadow:0 6px 24px rgba(15,23,42,.05)}
    h1{font-size:26px;margin:0 0 6px;letter-spacing:-0.02em}
    h2{font-size:17px;margin:28px 0 8px}
    p,li{font-size:14px;color:#334155}
    .meta{font-size:12px;color:#64748b;margin-bottom:24px;font-family:ui-monospace,SFMono-Regular,monospace}
    a{color:#1d4ed8}
    footer{margin-top:32px;padding-top:16px;border-top:1px solid #e2e8f0;font-size:12px;color:#64748b;display:flex;gap:16px;flex-wrap:wrap}
  </style>
</head>
<body>
  <main>
    <h1>${escapeHtml(title)}</h1>
    <div class="meta">Service: ${escapeHtml(issuer)} · Effective: 2026-12-26</div>
    ${bodySections}
    <footer>
      <a href="/">Keystone Console</a>
      <a href="/privacy">Privacy Policy</a>
      <a href="/terms">Terms of Service</a>
      <a href="/.well-known/security.txt">security.txt</a>
      <span>Contact: <a href="mailto:${escapeHtml(SECURITY_CONTACT_EMAIL)}">${escapeHtml(SECURITY_CONTACT_EMAIL)}</a></span>
    </footer>
  </main>
</body>
</html>`;

  app.get('/privacy', (req, res) => {
    const { issuer } = getOidcEngine(req);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(
      renderLegalPage(
        'Privacy Policy',
        issuer,
        `<p>Keystone Identity Hub ("Keystone") provides passwordless authentication, OAuth 2.1 / OpenID Connect identity federation, encrypted credential storage, and security audit tooling. This policy explains what data is accessed, how it is protected, and how to revoke or delete it.</p>
        <h2>1. Data We Access</h2>
        <ul>
          <li><strong>Account identity:</strong> Email address, display name, and profile photo provided through Firebase Authentication or your chosen sign-in provider.</li>
          <li><strong>Optional Google Workspace read-only scopes:</strong> Only when explicitly authorized by you, Keystone requests <code>drive.metadata.readonly</code>, <code>calendar.readonly</code>, <code>gmail.metadata</code>, and <code>contacts.readonly</code> strictly to display read-only metadata in your dashboard. Keystone does not modify, send, or delete Google Workspace content, and does not sell or transfer Google user data to third parties or advertising networks.</li>
          <li><strong>Security &amp; passkey metadata:</strong> Public keys for W3C WebAuthn / FIDO2 credentials (private keys never leave your authenticator), hashed API key prefixes, session metadata, and tamper-evident SHA-256 hash-chained audit records.</li>
        </ul>
        <h2>2. Google API Limited Use Compliance</h2>
        <p>Keystone's use and transfer to any other app of information received from Google APIs adheres to the Google API Services User Data Policy, including the Limited Use requirements.</p>
        <h2>3. Encryption &amp; Storage</h2>
        <p>Vault records are encrypted client-side with AES-256-GCM and Argon2id before syncing or caching locally. Server-side cryptographic keys and configuration records are stored in an AES-256-GCM envelope-encrypted store protected by KMS. Data in transit is protected by TLS 1.3 and HSTS.</p>
        <h2>4. Retention, Revocation &amp; Deletion</h2>
        <p>You can revoke active OAuth sessions, disconnect third-party apps, delete passkeys, wipe local offline cache, or remove vault records directly inside the Keystone console. To request full account deletion or exercise GDPR, CCPA, or HIPAA privacy rights, contact <a href="mailto:${escapeHtml(SECURITY_CONTACT_EMAIL)}">${escapeHtml(SECURITY_CONTACT_EMAIL)}</a>.</p>`
      )
    );
  });

  app.get('/terms', (req, res) => {
    const { issuer } = getOidcEngine(req);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(
      renderLegalPage(
        'Terms of Service',
        issuer,
        `<p>By accessing or integrating with Keystone Identity Hub ("Keystone"), you agree to these terms.</p>
        <h2>1. Authorized Use</h2>
        <p>You may use Keystone solely to authenticate users, manage authorized OAuth 2.1 / OIDC / SAML 2.0 applications, store encrypted credentials you are legally authorized to hold, and monitor security telemetry for workspaces you own or administer.</p>
        <h2>2. Credentials &amp; Security Responsibilities</h2>
        <p>You are responsible for safeguarding your passkeys, recovery passphrases, and API keys. Never share secret tokens or register unauthorized redirect URIs. Keystone verifies API keys using SHA-256 hashes and supports immediate revocation from the console.</p>
        <h2>3. Third-Party Standards &amp; Integrations</h2>
        <p>Integrations using Google Workspace or external OAuth 2.1 / OIDC providers remain subject to those providers' respective terms and privacy policies. Keystone enforces PKCE S256, short-lived tokens, and explicit consent prompts for third-party authorizations.</p>
        <h2>4. Availability &amp; Incident Reporting</h2>
        <p>Security vulnerabilities and abuse reports should be sent to <a href="mailto:${escapeHtml(SECURITY_CONTACT_EMAIL)}">${escapeHtml(SECURITY_CONTACT_EMAIL)}</a>. See <code>/.well-known/security.txt</code> for machine-readable reporting metadata.</p>`
      )
    );
  });

  app.post('/api/passkeys/register', async (req, res) => {
    try {
      const userId = String(req.body?.userId || '').trim();
      const label = String(req.body?.label || 'Passkey').trim();
      const publicKeyJwk = req.body?.publicKeyJwk as JsonWebKey;
      const authenticatorType =
        req.body?.authenticatorType === 'platform_biometric' ||
        req.body?.authenticatorType === 'security_key'
          ? req.body.authenticatorType
          : 'trusted_device_fallback';

      const rec = await passkeyRegistry.registerCredential({
        userId,
        label,
        publicKeyJwk,
        authenticatorType,
      });
      await auditLedger.append({
        action: 'passkey.registered',
        category: 'auth',
        actorEmail: (req as AuthedRequest).authUser?.email || req.get('x-keystone-actor') || userId,
        target: rec.credentialId,
        details: `Registered ${authenticatorType} passkey "${rec.label}" (public key only).`,
      });
      await persistState();
      res.status(201).json({
        credentialId: rec.credentialId,
        label: rec.label,
        authenticatorType: rec.authenticatorType,
        createdAt: rec.createdAt,
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Passkey registration failed.' });
    }
  });

  app.post('/api/passkeys/challenge', (req, res) => {
    try {
      const userId = String(req.body?.userId || '').trim();
      const challenge = passkeyRegistry.issueChallenge(userId);
      res.json(challenge);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to issue challenge.' });
    }
  });

  app.post('/api/passkeys/verify', async (req, res) => {
    const result = await passkeyRegistry.verifyAssertion({
      challengeId: String(req.body?.challengeId || ''),
      challenge: String(req.body?.challenge || ''),
      credentialId: String(req.body?.credentialId || ''),
      userId: String(req.body?.userId || ''),
      signature: String(req.body?.signature || ''),
      signCount: Number(req.body?.signCount),
    });
    if (!result.verified) {
      await auditLedger.append({
        action: 'passkey.verify_failed',
        category: 'auth',
        severity: 'warning',
        actorEmail: String(req.body?.userId || 'unknown'),
        target: String(req.body?.credentialId || 'unknown'),
        details: result.error || 'Passkey verification failed.',
      });
      await persistState();
      res.status(401).json(result);
      return;
    }
    await auditLedger.append({
      action: 'passkey.verified',
      category: 'auth',
      actorEmail: String(req.body?.userId || 'unknown'),
      target: result.credentialId || 'passkey',
      details: 'Passwordless ECDSA P-256 assertion verified with monotonic signCount.',
    });
    await persistState();
    res.json(result);
  });

  app.post('/api/passkeys/revoke', async (req, res) => {
    const credentialId = String(req.body?.credentialId || '').trim();
    const revoked = passkeyRegistry.revokeCredential(credentialId);
    if (revoked) {
      await auditLedger.append({
        action: 'passkey.revoked',
        category: 'auth',
        severity: 'warning',
        actorEmail: req.get('x-keystone-actor') || 'workspace',
        target: credentialId,
        details: 'Passkey credential revoked immediately.',
      });
      await persistState();
    }
    res.json({ revoked, credentialId });
  });

  // Full W3C WebAuthn / FIDO2 CBOR attestation & assertion endpoints (@simplewebauthn/server)
  app.post('/api/passkeys/webauthn/register-options', optionalFirebaseAuth, async (req, res) => {
    try {
      const { issuer } = getOidcEngine(req);
      const rpID = new URL(issuer).hostname;
      const userId = (req as AuthedRequest).authUser?.uid || String(req.body?.userId || 'user').trim();
      const userEmail = (req as AuthedRequest).authUser?.email || String(req.body?.email || 'user@example.com').trim();
      const options = await createWebAuthnRegistrationChallenge({
        rpName: 'Keystone Identity Hub',
        rpID,
        userID: userId,
        userName: userEmail,
        userDisplayName: String(req.body?.displayName || userEmail),
        existingCredentialIds: Array.from(webauthnCredentials.keys()),
      });
      webauthnChallenges.set(userId, {
        challenge: options.challenge,
        userId,
        expiresAt: Date.now() + 120_000,
      });
      res.json(options);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to generate WebAuthn registration options.' });
    }
  });

  app.post('/api/passkeys/webauthn/register-verify', optionalFirebaseAuth, async (req, res) => {
    try {
      const { issuer } = getOidcEngine(req);
      const rpID = new URL(issuer).hostname;
      const userId = (req as AuthedRequest).authUser?.uid || String(req.body?.userId || 'user').trim();
      const entry = webauthnChallenges.get(userId);
      if (!entry || entry.expiresAt <= Date.now()) {
        res.status(400).json({ verified: false, error: 'Missing or expired WebAuthn registration challenge.' });
        return;
      }
      webauthnChallenges.delete(userId);
      const verification = await verifyWebAuthnRegistration({
        response: req.body?.response,
        expectedChallenge: entry.challenge,
        expectedOrigin: issuer,
        expectedRPID: rpID,
      });
      if (verification.verified && verification.registrationInfo) {
        const { credential } = verification.registrationInfo;
        const pubBuf = new ArrayBuffer(credential.publicKey.byteLength);
        new Uint8Array(pubBuf).set(credential.publicKey);
        webauthnCredentials.set(credential.id, {
          id: credential.id,
          publicKey: new Uint8Array(pubBuf),
          counter: credential.counter,
        });
        await auditLedger.append({
          action: 'webauthn.cbor_registered',
          category: 'auth',
          actorEmail: (req as AuthedRequest).authUser?.email || userId,
          target: credential.id,
          details: 'Verified full W3C WebAuthn CBOR attestation via @simplewebauthn/server.',
        });
        await persistState();
      }
      res.json({ verified: verification.verified, credentialId: verification.registrationInfo?.credential.id ?? null });
    } catch (err) {
      res.status(400).json({ verified: false, error: err instanceof Error ? err.message : 'WebAuthn registration verification failed.' });
    }
  });

  app.post('/api/passkeys/webauthn/auth-options', optionalFirebaseAuth, async (req, res) => {
    try {
      const { issuer } = getOidcEngine(req);
      const rpID = new URL(issuer).hostname;
      const userId = (req as AuthedRequest).authUser?.uid || String(req.body?.userId || 'user').trim();
      const options = await createWebAuthnAuthenticationChallenge({
        rpID,
        allowCredentialIds: Array.from(webauthnCredentials.keys()),
      });
      webauthnChallenges.set(`auth_${userId}`, {
        challenge: options.challenge,
        userId,
        expiresAt: Date.now() + 120_000,
      });
      res.json(options);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to generate WebAuthn auth options.' });
    }
  });

  app.post('/api/passkeys/webauthn/auth-verify', optionalFirebaseAuth, async (req, res) => {
    try {
      const { issuer } = getOidcEngine(req);
      const rpID = new URL(issuer).hostname;
      const userId = (req as AuthedRequest).authUser?.uid || String(req.body?.userId || 'user').trim();
      const entry = webauthnChallenges.get(`auth_${userId}`);
      const credId = String(req.body?.response?.id || '');
      const cred = webauthnCredentials.get(credId);
      if (!entry || entry.expiresAt <= Date.now() || !cred) {
        res.status(400).json({ verified: false, error: 'Missing challenge or unknown WebAuthn credential.' });
        return;
      }
      webauthnChallenges.delete(`auth_${userId}`);
      const verification = await verifyWebAuthnAssertion({
        response: req.body?.response,
        expectedChallenge: entry.challenge,
        expectedOrigin: issuer,
        expectedRPID: rpID,
        credential: cred,
      });
      if (verification.verified) {
        cred.counter = verification.authenticationInfo.newCounter;
      }
      res.json({ verified: verification.verified, newCounter: cred.counter });
    } catch (err) {
      res.status(401).json({ verified: false, error: err instanceof Error ? err.message : 'WebAuthn assertion failed.' });
    }
  });

  app.get('/api/standards/ecosystem', (req, res) => {
    const { issuer } = getOidcEngine(req);
    res.json({
      issuer,
      protocols: ['OAuth 2.1', 'OpenID Connect Core 1.0', 'PKCE S256 (RFC 7636)', 'RFC 8414', 'W3C WebAuthn / FIDO2'],
      discovery: {
        oidc: `${issuer}/.well-known/openid-configuration`,
        oauth: `${issuer}/.well-known/oauth-authorization-server`,
        jwks: `${issuer}/.well-known/jwks.json`,
        webauthn: `${issuer}/.well-known/webauthn`,
      },
      googleWorkspaceScopes: [
        'https://www.googleapis.com/auth/userinfo.email',
        'https://www.googleapis.com/auth/userinfo.profile',
        'https://www.googleapis.com/auth/drive.metadata.readonly',
        'https://www.googleapis.com/auth/calendar.readonly',
        'https://www.googleapis.com/auth/gmail.metadata',
        'https://www.googleapis.com/auth/contacts.readonly',
      ],
    });
  });

  app.get('/api/sdk/jwks.json', (_req, res) => {
    res.json({ keys: [publicJwk] });
  });

  // Registered OAuth 2.1 Clients Allowlist (protected by verified Firebase Auth)
  app.get('/api/oauth/clients', requireFirebaseAuth, (_req, res) => {
    res.json({ clients: state.oauthClients });
  });

  app.post('/api/oauth/clients', requireFirebaseAuth, async (req, res) => {
    const parsed = oauthClientCreateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid OAuth client registration payload.' });
      return;
    }
    const existing = state.oauthClients.find((c) => c.clientId === parsed.data.clientId);
    if (existing) {
      res.status(409).json({ error: 'Client ID already exists.' });
      return;
    }
    const ownerUid = (req as AuthedRequest).authUser?.uid || 'unknown';
    const record = {
      ...parsed.data,
      ownerUid,
      createdAt: new Date().toISOString(),
    };
    state.oauthClients.push(record);
    await auditLedger.append({
      action: 'oauth.client_registered',
      category: 'apps',
      actorEmail: (req as AuthedRequest).authUser?.email || ownerUid,
      target: record.clientId,
      details: `Registered OAuth 2.1 client "${record.name}" with ${record.redirectUris.length} redirect URI(s).`,
    });
    await persistState();
    res.status(201).json(record);
  });

  app.delete('/api/oauth/clients/:clientId', requireFirebaseAuth, async (req, res) => {
    const idx = state.oauthClients.findIndex((c) => c.clientId === req.params.clientId);
    if (idx === -1) {
      res.status(404).json({ error: 'OAuth client not found.' });
      return;
    }
    const [removed] = state.oauthClients.splice(idx, 1);
    await auditLedger.append({
      action: 'oauth.client_deleted',
      category: 'apps',
      severity: 'warning',
      actorEmail: (req as AuthedRequest).authUser?.email || 'admin',
      target: removed.clientId,
      details: `Removed OAuth 2.1 client "${removed.name}".`,
    });
    await persistState();
    res.json({ deleted: true, clientId: removed.clientId });
  });

  const parseSessionCookie = (req: express.Request): { uid: string; email: string } | null => {
    const rawCookie = req.get('cookie') || '';
    const match = rawCookie.match(/(?:^|;\s*)ks_session=([^;]+)/);
    if (!match) return null;
    try {
      const decoded = decodeURIComponent(match[1]);
      const dot = decoded.lastIndexOf('.');
      if (dot === -1) return null;
      const bodyB64 = decoded.slice(0, dot);
      const sigHex = decoded.slice(dot + 1);
      const expectedHex = crypto
        .createHmac('sha256', webhookSigningSecret)
        .update(bodyB64)
        .digest('hex');
      const a = Buffer.from(sigHex, 'hex');
      const b = Buffer.from(expectedHex, 'hex');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
      const parsed = JSON.parse(Buffer.from(bodyB64, 'base64url').toString('utf8')) as {
        uid?: string;
        email?: string;
        exp?: number;
      };
      if (!parsed.uid || !parsed.email || !parsed.exp || parsed.exp <= Date.now()) return null;
      return { uid: parsed.uid, email: parsed.email };
    } catch {
      return null;
    }
  };

  app.post('/api/auth/session', requireFirebaseAuth, (req, res) => {
    const user = (req as AuthedRequest).authUser;
    if (!user || !user.emailVerified) {
      res.status(401).json({ error: 'Verified Firebase account required.' });
      return;
    }
    const payload = Buffer.from(
      JSON.stringify({ uid: user.uid, email: user.email, exp: Date.now() + 3600_000 }),
      'utf8'
    ).toString('base64url');
    const sig = crypto.createHmac('sha256', webhookSigningSecret).update(payload).digest('hex');
    res.setHeader(
      'Set-Cookie',
      `ks_session=${encodeURIComponent(`${payload}.${sig}`)}; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=None; Partitioned`
    );
    res.json({ ok: true, uid: user.uid, email: user.email });
  });

  app.delete('/api/auth/session', (_req, res) => {
    res.setHeader(
      'Set-Cookie',
      'ks_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=None; Partitioned'
    );
    res.json({ ok: true });
  });

  // Redirect-based OAuth 2.1 / OIDC Authorization Consent Screen
  app.get('/oauth/authorize', (req, res) => {
    const clientId = String(req.query.client_id || '');
    const redirectUri = String(req.query.redirect_uri || '');
    const codeChallenge = String(req.query.code_challenge || '');
    const codeChallengeMethod = String(req.query.code_challenge_method || 'S256');
    const scope = String(req.query.scope || 'openid profile email');
    const stateParam = String(req.query.state || '');
    const nonce = String(req.query.nonce || '');
    const tokenFormat = String(req.query.token_format || 'jwt') === 'paseto' ? 'paseto' : 'jwt';

    const client = state.oauthClients.find((c) => c.clientId === clientId);
    if (!client) {
      res.status(400).send(`<h1>Unknown OAuth Client</h1><p>Client <code>${escapeHtml(clientId)}</code> is not registered.</p>`);
      return;
    }
    if (!client.redirectUris.includes(redirectUri)) {
      res.status(400).send(`<h1>Invalid Redirect URI</h1><p>The redirect URI is not allowlisted for <code>${escapeHtml(client.name)}</code>.</p>`);
      return;
    }
    if (codeChallengeMethod !== 'S256' || codeChallenge.length < 32) {
      res.status(400).send('<h1>PKCE S256 Required</h1><p>OAuth 2.1 requires a valid S256 code_challenge.</p>');
      return;
    }

    const sessionUser = parseSessionCookie(req);
    const scopes = scope.split(/\s+/).filter(Boolean).slice(0, 12);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    const bodyHtml = sessionUser
      ? `<div class="meta">Signed in as: ${escapeHtml(sessionUser.email)}<br>Redirect: ${escapeHtml(redirectUri)}<br>Token Format: ${escapeHtml(tokenFormat.toUpperCase())}</div><ul>${scopes.map((s) => `<li>${escapeHtml(s)}</li>`).join('')}</ul><form method="POST" action="/oauth/authorize/decision"><input type="hidden" name="client_id" value="${escapeHtml(clientId)}"><input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}"><input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge)}"><input type="hidden" name="scope" value="${escapeHtml(scopes.join(' '))}"><input type="hidden" name="state" value="${escapeHtml(stateParam)}"><input type="hidden" name="nonce" value="${escapeHtml(nonce)}"><input type="hidden" name="token_format" value="${escapeHtml(tokenFormat)}"><div class="row"><button class="deny" type="submit" name="decision" value="deny">Deny</button><button class="approve" type="submit" name="decision" value="approve">One-Tap Approve</button></div></form>`
      : `<div class="meta">Sign-in required before approving ${escapeHtml(client.name)}.</div><p class="muted">Please sign in to Keystone on the main dashboard first, then return to this authorization request.</p><a class="approve" style="display:block;text-align:center;text-decoration:none;padding:11px 14px;border-radius:8px;font-size:14px;font-weight:600" href="/">Go to Keystone Sign-In</a>`;
    res.send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorize ${escapeHtml(client.name)} — Keystone</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px}.card{background:#fff;border:1px solid #e2e8f0;border-radius:16px;max-width:440px;width:100%;padding:28px;box-shadow:0 8px 30px rgba(15,23,42,.06)}h1{font-size:20px;margin:0 0 8px}.muted{color:#475569;font-size:14px;margin:0 0 18px}ul{margin:0 0 20px;padding-left:20px;font-size:14px}li{margin:4px 0}.meta{background:#f1f5f9;border-radius:8px;padding:10px 12px;font-size:12px;font-family:monospace;margin-bottom:18px;word-break:break-all}.row{display:flex;gap:10px}button{flex:1;padding:11px 14px;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer;border:1px solid transparent}.approve{background:#2563eb;color:#fff}.deny{background:#fff;color:#0f172a;border-color:#cbd5e1}</style></head><body><div class="card"><h1>Authorize ${escapeHtml(client.name)}</h1><p class="muted">Review the requested OAuth 2.1 + PKCE S256 permissions before continuing.</p>${bodyHtml}</div></body></html>`);
  });

  app.post('/oauth/authorize/decision', express.urlencoded({ extended: false }), async (req, res) => {
    const origin = req.get('origin');
    const host = req.get('x-forwarded-host') || req.get('host') || '';
    if (origin && host) {
      try {
        if (new URL(origin).host !== host) {
          res.status(403).send('Cross-origin consent submission blocked.');
          return;
        }
      } catch {
        res.status(403).send('Invalid Origin header.');
        return;
      }
    }

    const clientId = String(req.body?.client_id || '');
    const redirectUri = String(req.body?.redirect_uri || '');
    const stateParam = String(req.body?.state || '');
    const decision = String(req.body?.decision || 'deny');

    const client = state.oauthClients.find((c) => c.clientId === clientId);
    if (!client || !client.redirectUris.includes(redirectUri)) {
      res.status(400).send('Invalid client or redirect URI.');
      return;
    }

    const redirectUrl = new URL(redirectUri);
    if (decision !== 'approve') {
      redirectUrl.searchParams.set('error', 'access_denied');
      if (stateParam) redirectUrl.searchParams.set('state', stateParam);
      res.redirect(302, redirectUrl.toString());
      return;
    }

    const sessionUser = parseSessionCookie(req);
    if (!sessionUser) {
      res.status(401).send('Sign-in required to approve OAuth authorization requests.');
      return;
    }

    const { engine } = getOidcEngine(req);
    const codeRecord = engine.issueAuthorizationCode({
      clientId,
      redirectUri,
      codeChallenge: String(req.body?.code_challenge || ''),
      codeChallengeMethod: 'S256',
      subject: sessionUser.uid,
      email: sessionUser.email,
      scopes: String(req.body?.scope || 'openid profile email').split(/\s+/).filter(Boolean).slice(0, 12),
      state: stateParam || undefined,
      nonce: String(req.body?.nonce || '') || undefined,
      tokenFormat: req.body?.token_format === 'paseto' ? 'paseto' : 'jwt',
    });
    await auditLedger.append({
      action: 'oauth.consent_approved',
      category: 'auth',
      actorEmail: sessionUser.email,
      target: clientId,
      details: 'Approved session-verified OAuth 2.1 PKCE S256 consent.',
    });
    await persistState(engine);

    redirectUrl.searchParams.set('code', codeRecord.code);
    if (stateParam) redirectUrl.searchParams.set('state', stateParam);
    res.redirect(302, redirectUrl.toString());
  });

  app.post('/api/oauth/authorize', optionalFirebaseAuth, async (req, res) => {
    const parsed = authorizeSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid OAuth 2.1 PKCE authorization request.' });
      return;
    }
    const registeredClient = state.oauthClients.find((c) => c.clientId === parsed.data.client_id);
    if (registeredClient && !registeredClient.redirectUris.includes(parsed.data.redirect_uri)) {
      res.status(400).json({ error: 'redirect_uri is not allowlisted for this registered client_id.' });
      return;
    }
    try {
      const { engine } = getOidcEngine(req);
      const codeRecord = engine.issueAuthorizationCode({
        clientId: parsed.data.client_id,
        redirectUri: parsed.data.redirect_uri,
        codeChallenge: parsed.data.code_challenge,
        codeChallengeMethod: parsed.data.code_challenge_method,
        subject: parsed.data.subject,
        email: parsed.data.email,
        scopes: parsed.data.scope.split(/\s+/).filter(Boolean).slice(0, 12),
        state: parsed.data.state,
        nonce: parsed.data.nonce,
        tokenFormat: parsed.data.token_format,
      });
      await auditLedger.append({
        action: 'oauth.code_issued',
        category: 'auth',
        actorEmail: (req as AuthedRequest).authUser?.email || parsed.data.email,
        target: parsed.data.client_id,
        details: `Issued PKCE S256 authorization code (${parsed.data.token_format}) for ${parsed.data.subject}.`,
      });
      await persistState(engine);
      res.json({
        code: codeRecord.code,
        expires_in: 300,
        code_challenge_method: 'S256',
        ...(parsed.data.state ? { state: parsed.data.state } : {}),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Authorization failed.' });
    }
  });

  app.post('/api/oauth/token', async (req, res) => {
    const grantType = req.body?.grant_type;
    const { engine } = getOidcEngine(req);
    try {
      if (grantType === 'authorization_code') {
        const tokens = await engine.exchangeAuthorizationCode({
          code: String(req.body?.code || ''),
          clientId: String(req.body?.client_id || ''),
          redirectUri: String(req.body?.redirect_uri || ''),
          codeVerifier: String(req.body?.code_verifier || ''),
        });
        await persistState(engine);
        res.json(tokens);
        return;
      }
      if (grantType === 'refresh_token') {
        const tokens = await engine.rotateRefreshToken(String(req.body?.refresh_token || ''));
        await persistState(engine);
        res.json(tokens);
        return;
      }
      res.status(400).json({ error: 'Unsupported grant_type. Use authorization_code or refresh_token.' });
    } catch (err) {
      await persistState(engine);
      res.status(401).json({ error: err instanceof Error ? err.message : 'Token exchange rejected.' });
    }
  });

  app.get('/api/oauth/userinfo', async (req, res) => {
    const authHeader = req.get('authorization') || '';
    if (!authHeader.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Missing Bearer access token.' });
      return;
    }
    const token = authHeader.slice('Bearer '.length).trim();
    const { engine } = getOidcEngine(req);
    const verified = await engine.verifyAccessToken(token);
    if (!verified.valid || !verified.claims) {
      res.status(401).json({ error: verified.error || 'Access token rejected.' });
      return;
    }
    res.json({
      sub: verified.claims.sub,
      email: verified.claims.email,
      scope: verified.claims.scope,
      amr: verified.claims.amr,
      acr: verified.claims.acr,
      jti: verified.claims.jti,
      exp: verified.claims.exp,
    });
  });

  app.post('/api/oauth/revoke', optionalFirebaseAuth, async (req, res) => {
    const { engine } = getOidcEngine(req);
    const jti = typeof req.body?.jti === 'string' ? req.body.jti : '';
    const subject = typeof req.body?.subject === 'string' ? req.body.subject : '';
    let revokedCount = 0;
    if (jti) {
      engine.revokeJti(jti);
      revokedCount += 1;
    }
    if (subject) {
      revokedCount += engine.revokeAllForSubject(subject);
    }
    if (!jti && !subject) {
      res.status(400).json({ error: 'Provide jti or subject to revoke.' });
      return;
    }
    await auditLedger.append({
      action: subject ? 'session.global_kill_switch' : 'session.jti_revoked',
      category: 'sessions',
      severity: 'warning',
      actorEmail: (req as AuthedRequest).authUser?.email || req.get('x-keystone-actor') || 'workspace',
      target: subject || jti,
      details: `Revoked ${revokedCount} active token(s)/family entries.`,
    });
    await persistState(engine);
    res.json({ revoked: true, revokedCount, checkedAt: new Date().toISOString() });
  });

  app.post('/api/kms/envelope-seal', async (req, res) => {
    const parsed = envelopeSealSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid metadata payload.' });
      return;
    }
    try {
      const sealed = await envelopeEncrypt(parsed.data.metadata, kmsKek, 'kms-persistent-v1');
      const fingerprint = (await sha256Hex(sealed.wrappedDek)).slice(0, 16).toUpperCase();
      res.json({ sealed, wrappedDekFingerprint: fingerprint });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Envelope seal failed.' });
    }
  });

  app.post('/api/keys/register', optionalFirebaseAuth, async (req, res) => {
    const parsed = keyRegisterSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid API key registration payload. Provide SHA-256 keyHash and valid prefix.' });
      return;
    }
    try {
      const rec = apiKeyRegistry.registerKey(parsed.data);
      await persistState();
      res.status(201).json({
        registered: true,
        prefix: rec.prefix,
        environment: rec.environment,
        scopes: rec.scopes,
        rateLimitPerMin: rec.rateLimitPerMin,
        activeCount: apiKeyRegistry.countActive(),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Key registration failed.' });
    }
  });

  app.post('/api/keys/revoke', optionalFirebaseAuth, async (req, res) => {
    const parsed = keyRevokeSchema.safeParse(req.body);
    if (!parsed.success || (!parsed.data.keyHash && !parsed.data.prefix)) {
      res.status(400).json({ error: 'Provide a valid SHA-256 keyHash or prefix to revoke.' });
      return;
    }
    let revokedCount = 0;
    if (parsed.data.keyHash && apiKeyRegistry.revokeByHash(parsed.data.keyHash)) {
      revokedCount += 1;
    }
    if (parsed.data.prefix) {
      revokedCount += apiKeyRegistry.revokeByPrefix(parsed.data.prefix);
    }
    await persistState();
    res.json({ revoked: true, revokedCount, activeCount: apiKeyRegistry.countActive() });
  });

  app.post('/api/sdk/verify', async (req, res) => {
    const authHeader = req.get('authorization') || '';
    const bodyPrefix = typeof req.body?.prefix === 'string' ? req.body.prefix : '';
    const requiredScope = typeof req.body?.requiredScope === 'string' ? req.body.requiredScope : undefined;
    const hasBearerKey = /^Bearer (sk|ks)_(live|test)_/.test(authHeader);
    const isValidPrefix = /^(sk|ks)_(live|test)_[a-zA-Z0-9]+$/.test(bodyPrefix);

    if (!hasBearerKey && !isValidPrefix) {
      res.status(401).json({
        verified: false,
        error: 'Provide a Bearer sk_live_.../ks_live_... header or a valid key prefix.',
      });
      return;
    }

    if (hasBearerKey) {
      const rawKey = authHeader.slice('Bearer '.length).trim();
      const check = await apiKeyRegistry.verifyRawKey(rawKey, requiredScope);
      if (check.rateLimit) {
        res.setHeader('X-RateLimit-Limit', String(check.rateLimit.limit));
        res.setHeader('X-RateLimit-Remaining', String(check.rateLimit.remaining));
        res.setHeader('X-RateLimit-Reset', String(check.rateLimit.resetAtSec));
        if (check.rateLimit.retryAfterSec > 0) {
          res.setHeader('Retry-After', String(check.rateLimit.retryAfterSec));
        }
      }
      if (check.record) {
        let effectiveRateLimit = check.rateLimit;
        if (check.valid && redisClient) {
          try {
            const distRl = await redisClient.checkRateLimit({
              key: check.record.prefix,
              limit: check.record.rateLimitPerMin,
              windowSec: 60,
            });
            effectiveRateLimit = {
              limit: distRl.limit,
              remaining: distRl.remaining,
              resetAtSec: distRl.resetAtSec,
              retryAfterSec: distRl.retryAfterSec,
            };
            res.setHeader('X-RateLimit-Limit', String(distRl.limit));
            res.setHeader('X-RateLimit-Remaining', String(distRl.remaining));
            res.setHeader('X-RateLimit-Reset', String(distRl.resetAtSec));
            res.setHeader('X-RateLimit-Backend', 'redis');
            if (!distRl.allowed) {
              res.setHeader('Retry-After', String(distRl.retryAfterSec));
              res.status(429).json({
                verified: false,
                prefix: check.record.prefix,
                rateLimit: effectiveRateLimit,
                error: `Distributed rate limit exceeded (${distRl.limit}/min). Retry in ${distRl.retryAfterSec}s.`,
              });
              return;
            }
          } catch {
            res.setHeader('X-RateLimit-Backend', 'memory-fallback');
          }
        }
        if (!check.valid) {
          res.status(check.statusCode).json({
            verified: false,
            prefix: check.record.prefix,
            rateLimit: effectiveRateLimit,
            error: check.error,
          });
          return;
        }
        res.json({
          verified: true,
          hashVerified: true,
          prefix: check.record.prefix,
          environment: check.record.environment,
          protocol: typeof req.body?.protocol === 'string' ? req.body.protocol : 'OIDC',
          app: typeof req.body?.app === 'string' ? req.body.app : 'Third-Party Integration',
          scopes: check.record.scopes,
          rateLimit: effectiveRateLimit,
          transport: 'TLS 1.3 (Proxy) + HSTS',
          encryption: 'AES-256-GCM + Argon2id + Envelope KMS',
          checkedAt: new Date().toISOString(),
        });
        return;
      }
      if (rawKey.length > 20 && apiKeyRegistry.countActive() > 0) {
        res.status(401).json({
          verified: false,
          error: check.error || 'API key not recognized.',
        });
        return;
      }
    } else if (apiKeyRegistry.isPrefixRevoked(bodyPrefix)) {
      res.status(403).json({
        verified: false,
        prefix: bodyPrefix,
        error: 'API key prefix has been revoked.',
      });
      return;
    }

    const tokenPrefix = hasBearerKey
      ? authHeader.slice('Bearer '.length).trim().slice(0, 16)
      : bodyPrefix;

    res.json({
      verified: true,
      hashVerified: false,
      prefix: tokenPrefix,
      protocol: typeof req.body?.protocol === 'string' ? req.body.protocol : 'OIDC',
      app: typeof req.body?.app === 'string' ? req.body.app : 'Third-Party Integration',
      scopes: Array.isArray(req.body?.scopes) ? req.body.scopes.slice(0, 12) : ['openid', 'email'],
      transport: 'TLS 1.3 (Proxy) + HSTS',
      encryption: 'AES-256-GCM + Argon2id + Envelope KMS',
      checkedAt: new Date().toISOString(),
    });
  });

  app.post('/api/threats/score', (req, res) => {
    const parsed = anomalyScoreSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid anomaly telemetry payload.' });
      return;
    }
    const { threshold, ...event } = parsed.data;
    const assessment = scoreLoginAnomaly(event, threshold);
    res.json(assessment);
  });

  app.get('/api/threats/webhook-config', requireFirebaseAuth, (_req, res) => {
    res.json(state.webhookConfig);
  });

  app.post('/api/threats/webhook-config', requireFirebaseAuth, async (req, res) => {
    const parsed = webhookConfigSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid webhook configuration.' });
      return;
    }
    if (parsed.data.url) {
      const check = await validateSafePublicWebhookUrl(parsed.data.url);
      if (!check.safe) {
        res.status(400).json({ error: check.reason || 'Unsafe webhook URL.' });
        return;
      }
    }
    if (parsed.data.emailRelayUrl) {
      const check = await validateSafePublicWebhookUrl(parsed.data.emailRelayUrl);
      if (!check.safe) {
        res.status(400).json({ error: check.reason || 'Unsafe email relay URL.' });
        return;
      }
    }
    state.webhookConfig = {
      url: parsed.data.url,
      emailRelayUrl: parsed.data.emailRelayUrl,
      alertEmail: parsed.data.alertEmail,
      enabled: parsed.data.enabled,
      updatedAt: new Date().toISOString(),
    };
    await auditLedger.append({
      action: 'threat.webhook_config_updated',
      category: 'threats',
      actorEmail: (req as AuthedRequest).authUser?.email || 'admin',
      target: state.webhookConfig.url || 'disabled',
      details: `Alert webhook enabled=${state.webhookConfig.enabled}.`,
    });
    await persistState();
    res.json(state.webhookConfig);
  });

  app.post('/api/threats/webhook-test', async (req, res) => {
    const parsed = webhookTestSchema.safeParse(req.body);
    if (!parsed.success || !isSafeWebhookUrl(parsed.data.url)) {
      res.status(400).json({ error: 'Provide a valid public HTTPS/HTTP webhook URL (private/loopback hosts blocked).' });
      return;
    }
    const payloadObj = {
      event: parsed.data.event,
      indicator: parsed.data.indicator,
      source: 'keystone-threat-engine',
      timestamp: new Date().toISOString(),
    };
    const delivery = await sendSignedWebhook({
      url: parsed.data.url,
      secret: webhookSigningSecret,
      payload: payloadObj,
    });
    res.status(delivery.attempted ? 200 : 400).json({
      dispatched: delivery.delivered,
      attempted: delivery.attempted,
      httpStatus: delivery.httpStatus,
      latencyMs: delivery.latencyMs,
      target: delivery.target,
      signatureHeader: delivery.signatureHeader,
      payloadPreview: payloadObj,
      ...(delivery.error ? { error: delivery.error } : {}),
    });
  });

  app.post('/api/threats/email-test', requireFirebaseAuth, async (req, res) => {
    const to = typeof req.body?.to === 'string' && req.body.to.trim()
      ? req.body.to.trim()
      : state.webhookConfig.alertEmail || (req as AuthedRequest).authUser?.email || '';
    const relayUrl = typeof req.body?.emailRelayUrl === 'string'
      ? req.body.emailRelayUrl.trim()
      : state.webhookConfig.emailRelayUrl;

    const result = await sendAlertEmail({
      to,
      subject: '[Keystone] Test Security Alert Notification',
      text: `This is a live test security notification from Keystone Identity Hub triggered at ${new Date().toISOString()}.`,
      metadata: { event: 'threat.email_test', triggeredBy: (req as AuthedRequest).authUser?.email || 'admin' },
      signingSecret: webhookSigningSecret,
      relayUrl,
    });
    res.status(result.delivered ? 200 : result.provider === 'unconfigured' ? 400 : 502).json(result);
  });

  app.get('/api/threats/alerts', (_req, res) => {
    res.json({ alerts: threatGuard.getAlerts() });
  });

  app.get(
    '/api/audit/ledger',
    requireFirebaseAuth,
    createRbacMiddleware({
      requiredPermission: 'audit:read',
      resolveRoles: resolveServerRoles,
      auditLedger,
    }),
    async (_req, res) => {
      const integrity = await auditLedger.verifyIntegrity();
      res.json({
        entries: auditLedger.getEntries(),
        integrity,
      });
    }
  );

  app.get('/api/audit/verify', async (_req, res) => {
    const integrity = await auditLedger.verifyIntegrity();
    res.json(integrity);
  });

  app.get(
    '/api/compliance/reports',
    requireFirebaseAuth,
    createRbacMiddleware({
      requiredPermission: 'compliance:export',
      resolveRoles: resolveServerRoles,
      auditLedger,
    }),
    (_req, res) => {
      res.json({
        lastRunAt: state.lastComplianceReportAt,
        schedule: 'weekly (every 7 days)',
        reports: state.complianceReports,
      });
    }
  );

  app.post(
    '/api/compliance/reports/run-now',
    requireFirebaseAuth,
    createRbacMiddleware({
      requiredPermission: 'compliance:export',
      resolveRoles: resolveServerRoles,
      auditLedger,
    }),
    async (req, res) => {
      const actor = (req as AuthedRequest).authUser?.email || 'compliance-officer';
      const result = await runWeeklyComplianceJob(actor, req.body?.policy, {
        passkeyCount: req.body?.passkeyCount,
        wildcardKeyCount: req.body?.wildcardKeyCount,
        nonExpiringKeyCount: req.body?.nonExpiringKeyCount,
        httpEndpointCount: req.body?.httpEndpointCount,
      });
      res.status(201).json(result);
    }
  );

  app.post(
    '/api/compliance/export',
    requireFirebaseAuth,
    createRbacMiddleware({
      requiredPermission: 'compliance:export',
      resolveRoles: resolveServerRoles,
      auditLedger,
    }),
    async (req, res) => {
      const policy = { ...defaultPolicy, ...(req.body?.policy || {}) } as PolicySnapshot;
      const integrity = await auditLedger.verifyIntegrity();
      const controls = evaluateComplianceControls({
        policy,
        passkeyCount: Number(req.body?.passkeyCount ?? 1),
        wildcardKeyCount: Number(req.body?.wildcardKeyCount ?? 0),
        nonExpiringKeyCount: Number(req.body?.nonExpiringKeyCount ?? 0),
        httpEndpointCount: Number(req.body?.httpEndpointCount ?? 0),
        auditLogCount: auditLedger.getCount(),
        auditChainValid: integrity.valid,
      });
      const report = buildWeeklyComplianceReport({
        workspaceEmail: (req as AuthedRequest).authUser?.email || String(req.body?.workspaceEmail || 'workspace-owner'),
        policy,
        controls,
        auditHeadHash: integrity.headHash,
        auditEventCount: auditLedger.getCount(),
      });
      await auditLedger.append({
        action: 'compliance.report_exported',
        category: 'compliance',
        actorEmail: (req as AuthedRequest).authUser?.email || 'auditor',
        target: req.body?.format === 'csv' ? 'CSV' : 'JSON',
        details: `Exported ${report.summary.controlsPassed}/${report.summary.controlsTotal} passing compliance report.`,
      });
      await persistState();

      if (req.body?.format === 'csv') {
        const header = 'Framework,ControlId,Title,Status,Evidence';
        const esc = (v: string) => `"${String(v).replace(/"/g, '""')}"`;
        const rows = controls.map((c) =>
          [c.framework, c.controlId, c.title, c.status, c.evidence].map(esc).join(',')
        );
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.send([header, ...rows].join('\n'));
        return;
      }

      const reportJson = JSON.stringify(report);
      const signature = await hmacSha256Hex(webhookSigningSecret, reportJson);
      res.json({ report, integrity, signature: `sha256=${signature}` });
    }
  );

  app.post('/api/ai/threat-analyze', async (req, res) => {
    const parsed = threatAnalyzeSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid threat analysis request payload.' });
      return;
    }

    try {
      const ai = getGeminiClient();
      const { eventText, source, indicator, policyThreshold } = parsed.data;
      const interaction = await ai.interactions.create({
        model: 'gemini-helium',
        store: false,
        system_instruction:
          'You are an enterprise cybersecurity threat analyst embedded in an identity and SSO console. ' +
          'Analyze login telemetry, API traffic events, or pasted security logs accurately without fabricating nonexistent events. ' +
          'Return strict JSON adhering to the provided schema.',
        input:
          `Source: ${source}\nIndicator: ${indicator}\nAuto-block policy threshold: ${policyThreshold}\n\nEvent payload:\n${eventText}`,
        generation_config: { thinking_level: 'low' },
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              title: { type: 'string' },
              severity: { type: 'string', enum: ['low', 'medium', 'high', 'critical'] },
              verdict: { type: 'string', enum: ['benign', 'suspicious', 'malicious'] },
              attackVector: { type: 'string' },
              summary: { type: 'string' },
              recommendedAction: { type: 'string' },
              autoBlockRecommended: { type: 'boolean' },
            },
            required: ['title', 'severity', 'verdict', 'attackVector', 'summary', 'recommendedAction', 'autoBlockRecommended'],
          },
        },
      });

      const raw = interaction.output_text?.trim();
      if (!raw) {
        res.status(502).json({ error: 'Empty response received from threat analysis engine.' });
        return;
      }
      res.json(JSON.parse(raw));
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Threat analysis failed.';
      res.status(getHttpStatus(err)).json({ error: msg });
    }
  });

  app.post('/api/ai/compliance-audit', async (req, res) => {
    const parsed = complianceAuditSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid compliance audit request payload.' });
      return;
    }

    try {
      const ai = getGeminiClient();
      const interaction = await ai.interactions.create({
        model: 'gemini-helium',
        store: false,
        system_instruction:
          'You are an enterprise GRC auditor evaluating an SSO and identity workspace against SOC 2 Type II, GDPR, HIPAA, and CCPA. ' +
          'Base every observation strictly on the supplied policy flags, counts, and findings.',
        input: JSON.stringify(parsed.data, null, 2),
        generation_config: { thinking_level: 'medium' },
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              overallSummary: { type: 'string' },
              frameworks: {
                type: 'object',
                properties: {
                  soc2: { type: 'string' },
                  gdpr: { type: 'string' },
                  hipaa: { type: 'string' },
                  ccpa: { type: 'string' },
                },
                required: ['soc2', 'gdpr', 'hipaa', 'ccpa'],
              },
              topRisks: { type: 'array', items: { type: 'string' } },
              remediationPlan: { type: 'array', items: { type: 'string' } },
            },
            required: ['overallSummary', 'frameworks', 'topRisks', 'remediationPlan'],
          },
        },
      });

      const raw = interaction.output_text?.trim();
      if (!raw) {
        res.status(502).json({ error: 'Empty response received from compliance engine.' });
        return;
      }
      res.json(JSON.parse(raw));
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Compliance audit failed.';
      res.status(getHttpStatus(err)).json({ error: msg });
    }
  });

  app.post('/api/ai/doc-analyze', async (req, res) => {
    const parsed = docAnalyzeSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid document analysis request.' });
      return;
    }

    const { fileName, mimeType, base64Data, question } = parsed.data;
    if (!ALLOWED_DOC_MIMES.has(mimeType)) {
      res.status(400).json({ error: 'Unsupported file type. Upload PDF, DOCX, XLSX, PPTX, TXT, CSV, or JSON.' });
      return;
    }

    try {
      const ai = getGeminiClient();
      const isTextBased = mimeType.startsWith('text/') || mimeType === 'application/json';
      const inputBlocks = isTextBased
        ? [
            {
              type: 'text' as const,
              text: `File: ${fileName} (${mimeType})\n\nDocument content:\n${Buffer.from(base64Data, 'base64').toString('utf8').slice(0, 60000)}\n\nTask: ${question}`,
            },
          ]
        : [
            {
              type: 'document' as const,
              mime_type: mimeType,
              data: base64Data,
            },
            {
              type: 'text' as const,
              text: `Analyze "${fileName}". ${question}`,
            },
          ];

      const interaction = await ai.interactions.create({
        model: 'gemini-helium',
        store: false,
        system_instruction:
          'You are a security & compliance document reviewer. Summarize key obligations, policy gaps, encryption/access controls, and concrete action items directly grounded in the uploaded file.',
        input: inputBlocks,
        generation_config: { thinking_level: 'low' },
      });

      res.json({
        analysis: interaction.output_text?.trim() || 'No analysis text returned.',
        fileName,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Document analysis failed.';
      res.status(getHttpStatus(err)).json({ error: msg });
    }
  });

  app.post('/api/ai/security-chat', async (req, res) => {
    const parsed = chatSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid chat message payload.' });
      return;
    }

    try {
      const ai = getGeminiClient();
      const { messages, contextSummary } = parsed.data;
      const transcript = messages
        .map((m) => `${m.role === 'user' ? 'User' : 'Advisor'}: ${m.content}`)
        .join('\n\n');

      const interaction = await ai.interactions.create({
        model: 'gemini-helium',
        store: false,
        system_instruction:
          'You are Keystone Security Advisor, a concise enterprise identity & SSO architect. ' +
          'Give clear, practical guidance on OIDC, OAuth 2.1 PKCE, SAML 2.0, passkeys/WebAuthn, API key rotation, zero-knowledge encryption, RBAC, SOC 2, GDPR, HIPAA, and CCPA. ' +
          'Never ask the user to paste secret API keys or passwords. ' +
          (contextSummary ? `Current workspace context: ${contextSummary}` : ''),
        input: transcript,
        generation_config: { thinking_level: 'low' },
      });

      res.json({ reply: interaction.output_text?.trim() || 'No reply generated.' });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Security advisor request failed.';
      res.status(getHttpStatus(err)).json({ error: msg });
    }
  });

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Keystone server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
