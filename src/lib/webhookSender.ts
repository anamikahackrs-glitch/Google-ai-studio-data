/**
 * /src/lib/webhookSender.ts
 * Real outbound HTTPS/HTTP webhook delivery with strict SSRF host & DNS IP blocking,
 * HMAC-SHA256 signature headers, and bounded timeouts.
 */

import dns from 'node:dns/promises';
import net from 'node:net';
import { hmacSha256Hex } from '../crypto/engine.ts';

export function isBlockedIp(ip: string): boolean {
  const normalized = ip.toLowerCase();
  if (normalized === '::1' || normalized === '::' || normalized.startsWith('fc') || normalized.startsWith('fd') || normalized.startsWith('fe80:')) {
    return true;
  }
  const v4Mapped = normalized.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  const ipv4 = v4Mapped ? v4Mapped[1] : normalized;
  if (net.isIPv4(ipv4)) {
    const [a, b] = ipv4.split('.').map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

export async function validateSafePublicWebhookUrl(
  rawUrl: string,
  options?: { allowLoopbackForTest?: boolean }
): Promise<{ safe: boolean; url?: URL; reason?: string }> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { safe: false, reason: 'Malformed webhook URL.' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { safe: false, reason: 'Only HTTPS/HTTP webhook URLs are allowed.' };
  }
  const host = parsed.hostname.toLowerCase();
  if (options?.allowLoopbackForTest) {
    return { safe: true, url: parsed };
  }
  if (
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    isBlockedIp(host)
  ) {
    return { safe: false, reason: 'Private, loopback, and link-local hosts are blocked.' };
  }
  try {
    const records = await dns.lookup(host, { all: true });
    if (records.length === 0) {
      return { safe: false, reason: 'Webhook hostname could not be resolved.' };
    }
    for (const rec of records) {
      if (isBlockedIp(rec.address)) {
        return { safe: false, reason: 'Webhook hostname resolves to a restricted internal IP.' };
      }
    }
  } catch {
    return { safe: false, reason: 'Webhook hostname DNS lookup failed.' };
  }
  return { safe: true, url: parsed };
}

export interface WebhookDeliveryResult {
  attempted: boolean;
  delivered: boolean;
  target: string;
  httpStatus: number | null;
  latencyMs: number;
  signatureHeader: string;
  error?: string;
}

export async function sendSignedWebhook(params: {
  url: string;
  secret: string;
  payload: Record<string, unknown>;
  timeoutMs?: number;
  allowLoopbackForTest?: boolean;
}): Promise<WebhookDeliveryResult> {
  const payloadStr = JSON.stringify(params.payload);
  const signature = await hmacSha256Hex(params.secret, payloadStr);
  const signatureHeader = `sha256=${signature}`;

  const check = await validateSafePublicWebhookUrl(params.url, {
    allowLoopbackForTest: params.allowLoopbackForTest,
  });
  if (!check.safe || !check.url) {
    return {
      attempted: false,
      delivered: false,
      target: params.url,
      httpStatus: null,
      latencyMs: 0,
      signatureHeader,
      error: check.reason || 'Webhook URL blocked by SSRF guard.',
    };
  }

  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), params.timeoutMs ?? 5000);
  try {
    const res = await fetch(check.url.toString(), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Keystone-Signature-256': signatureHeader,
        'User-Agent': 'Keystone-ThreatGuard/1.0',
      },
      body: payloadStr,
      signal: controller.signal,
      redirect: 'manual',
    });
    return {
      attempted: true,
      delivered: res.ok,
      target: check.url.toString(),
      httpStatus: res.status,
      latencyMs: Date.now() - started,
      signatureHeader,
      ...(res.ok ? {} : { error: `Remote endpoint responded HTTP ${res.status}.` }),
    };
  } catch (err) {
    return {
      attempted: true,
      delivered: false,
      target: check.url.toString(),
      httpStatus: null,
      latencyMs: Date.now() - started,
      signatureHeader,
      error: err instanceof Error ? err.message : 'Outbound webhook delivery failed.',
    };
  } finally {
    clearTimeout(timer);
  }
}
