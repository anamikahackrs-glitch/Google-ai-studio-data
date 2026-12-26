/**
 * /src/lib/emailSender.ts
 * Production transactional alert & compliance report email adapter.
 * Supports:
 *   1. Resend REST API (`RESEND_API_KEY` + `ALERT_FROM_EMAIL`) pinned to https://api.resend.com/emails
 *   2. HMAC-SHA256 signed HTTPS email-relay webhook (`ALERT_EMAIL_WEBHOOK_URL` or configured relay)
 * Never fabricates delivery — returns explicit provider status and error details.
 */

import { sendSignedWebhook } from './webhookSender.ts';

export interface EmailDeliveryResult {
  delivered: boolean;
  provider: 'resend' | 'webhook-relay' | 'unconfigured';
  httpStatus: number | null;
  id?: string;
  error?: string;
}

export async function sendAlertEmail(params: {
  to: string;
  subject: string;
  text: string;
  metadata?: Record<string, unknown>;
  signingSecret: string;
  relayUrl?: string;
  resendApiKey?: string;
  fromEmail?: string;
  fetchImpl?: typeof fetch;
  allowLoopbackRelayForTest?: boolean;
}): Promise<EmailDeliveryResult> {
  const recipient = params.to.trim();
  if (!recipient || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(recipient)) {
    return {
      delivered: false,
      provider: 'unconfigured',
      httpStatus: null,
      error: 'Valid recipient email address is required.',
    };
  }

  const resendKey = (params.resendApiKey ?? process.env.RESEND_API_KEY ?? '').trim();
  const fromEmail = (
    params.fromEmail ??
    process.env.ALERT_FROM_EMAIL ??
    'Keystone Security <security@resend.dev>'
  ).trim();
  const fetchFn = params.fetchImpl ?? fetch;

  if (resendKey) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const res = await fetchFn('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${resendKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: fromEmail,
          to: [recipient],
          subject: params.subject,
          text: params.text,
        }),
        signal: controller.signal,
      });
      const data = (await res.json().catch(() => ({}))) as { id?: string; message?: string };
      return {
        delivered: res.ok,
        provider: 'resend',
        httpStatus: res.status,
        ...(data.id ? { id: data.id } : {}),
        ...(res.ok ? {} : { error: data.message || `Resend returned HTTP ${res.status}.` }),
      };
    } catch (err) {
      return {
        delivered: false,
        provider: 'resend',
        httpStatus: null,
        error: err instanceof Error ? err.message : 'Resend API request failed.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  const relayUrl = (params.relayUrl ?? process.env.ALERT_EMAIL_WEBHOOK_URL ?? '').trim();
  if (relayUrl) {
    const res = await sendSignedWebhook({
      url: relayUrl,
      secret: params.signingSecret,
      payload: {
        to: recipient,
        subject: params.subject,
        text: params.text,
        ...(params.metadata ?? {}),
        timestamp: new Date().toISOString(),
      },
      allowLoopbackForTest: params.allowLoopbackRelayForTest,
    });
    return {
      delivered: res.delivered,
      provider: 'webhook-relay',
      httpStatus: res.httpStatus,
      ...(res.error ? { error: res.error } : {}),
    };
  }

  return {
    delivered: false,
    provider: 'unconfigured',
    httpStatus: null,
    error: 'No email provider configured. Set RESEND_API_KEY or ALERT_EMAIL_WEBHOOK_URL.',
  };
}
