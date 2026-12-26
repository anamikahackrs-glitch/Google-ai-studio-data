/**
 * /src/threat-ai/middleware.ts
 * Real-time AI-driven threat detection middleware for Express.
 * Scores impossible travel, device fingerprint drift, brute-force velocity, and API spikes,
 * automatically blocking high-risk requests and issuing HMAC-signed security alerts.
 */

import type { NextFunction, Request, Response } from 'express';
import { hmacSha256Hex } from '../crypto/engine.ts';
import { scoreLoginAnomaly, type AnomalyAssessment, type RiskLevel } from './scoring.ts';

export interface SecurityAlertEvent {
  alertId: string;
  timestamp: string;
  ip: string;
  path: string;
  method: string;
  assessment: AnomalyAssessment;
  blocked: boolean;
  signature: string;
}

interface GeoRecord {
  lat: number;
  lon: number;
  timestampMs: number;
}

export class ThreatGuard {
  private readonly threshold: RiskLevel;
  private readonly signingSecret: string;
  private readonly baselineRpm: number;
  private readonly knownDevices = new Set<string>();
  private readonly lastGeoByIp = new Map<string, GeoRecord>();
  private readonly requestTimestampsByIp = new Map<string, number[]>();
  private readonly alerts: SecurityAlertEvent[] = [];
  private readonly onAlert?: (alert: SecurityAlertEvent) => void | Promise<void>;

  constructor(options: {
    threshold?: RiskLevel;
    signingSecret: string;
    baselineApiRequestsPerMinute?: number;
    knownDevices?: string[];
    onAlert?: (alert: SecurityAlertEvent) => void | Promise<void>;
  }) {
    this.threshold = options.threshold ?? 'high';
    this.signingSecret = options.signingSecret;
    this.baselineRpm = options.baselineApiRequestsPerMinute ?? 30;
    this.onAlert = options.onAlert;
    options.knownDevices?.forEach((fp) => this.knownDevices.add(fp));
  }

  registerTrustedDevice(fingerprint: string): void {
    if (fingerprint.trim()) this.knownDevices.add(fingerprint.trim());
  }

  getAlerts(): SecurityAlertEvent[] {
    return this.alerts.slice(-100).map((a) => ({ ...a }));
  }

  exportAlerts(): SecurityAlertEvent[] {
    return this.alerts.slice(-500).map((a) => ({ ...a }));
  }

  importAlerts(records: SecurityAlertEvent[]): void {
    this.alerts.length = 0;
    for (const r of records.slice(-500)) {
      this.alerts.push({ ...r });
    }
  }

  private trackRpm(ip: string, nowMs: number): number {
    const cutoff = nowMs - 60_000;
    const list = (this.requestTimestampsByIp.get(ip) ?? []).filter((t) => t > cutoff);
    list.push(nowMs);
    this.requestTimestampsByIp.set(ip, list);
    return list.length;
  }

  async evaluateRequest(params: {
    ip: string;
    path: string;
    method: string;
    deviceFingerprint?: string;
    lat?: number;
    lon?: number;
    failedAttemptsLast5Min?: number;
    newCountry?: boolean;
    nowMs?: number;
  }): Promise<{ blocked: boolean; assessment: AnomalyAssessment; alert: SecurityAlertEvent | null }> {
    const nowMs = params.nowMs ?? Date.now();
    const rpm = this.trackRpm(params.ip, nowMs);
    const prevGeo = this.lastGeoByIp.get(params.ip);
    const minutesSinceLast =
      prevGeo && nowMs > prevGeo.timestampMs ? (nowMs - prevGeo.timestampMs) / 60_000 : undefined;

    const deviceFp = params.deviceFingerprint?.trim() || 'default-browser';
    const knownList = Array.from(this.knownDevices);

    const assessment = scoreLoginAnomaly(
      {
        lat: params.lat,
        lon: params.lon,
        prevLat: prevGeo?.lat,
        prevLon: prevGeo?.lon,
        minutesSinceLastLogin: minutesSinceLast,
        failedAttemptsLast5Min: params.failedAttemptsLast5Min ?? 0,
        deviceFingerprint: deviceFp,
        knownDeviceFingerprints: knownList,
        apiRequestsPerMinute: rpm,
        baselineApiRequestsPerMinute: this.baselineRpm,
        newCountry: params.newCountry,
      },
      this.threshold
    );

    if (typeof params.lat === 'number' && typeof params.lon === 'number' && !assessment.autoBlock) {
      this.lastGeoByIp.set(params.ip, { lat: params.lat, lon: params.lon, timestampMs: nowMs });
    }

    let alert: SecurityAlertEvent | null = null;
    if (assessment.autoBlock || assessment.level === 'high' || assessment.level === 'critical') {
      const alertId = `alt_${nowMs}_${Math.random().toString(36).slice(2, 8)}`;
      const payloadForSig = JSON.stringify({
        alertId,
        ip: params.ip,
        path: params.path,
        score: assessment.score,
        level: assessment.level,
        blocked: assessment.autoBlock,
      });
      const signature = await hmacSha256Hex(this.signingSecret, payloadForSig);
      alert = {
        alertId,
        timestamp: new Date(nowMs).toISOString(),
        ip: params.ip,
        path: params.path,
        method: params.method,
        assessment,
        blocked: assessment.autoBlock,
        signature: `sha256=${signature}`,
      };
      this.alerts.push(alert);
      if (this.alerts.length > 500) {
        this.alerts.shift();
      }
      if (this.onAlert) {
        await this.onAlert(alert);
      }
    }

    return { blocked: assessment.autoBlock, assessment, alert };
  }
}

export function createThreatDetectionMiddleware(guard: ThreatGuard) {
  return async (req: Request, res: Response, next: NextFunction) => {
    const parseOptNum = (headerVal: string | undefined): number | undefined => {
      if (!headerVal) return undefined;
      const n = Number(headerVal);
      return Number.isFinite(n) ? n : undefined;
    };

    try {
      const ip = String(req.get('x-forwarded-for') || req.ip || '127.0.0.1').split(',')[0].trim();
      const result = await guard.evaluateRequest({
        ip,
        path: req.path,
        method: req.method,
        deviceFingerprint: req.get('x-keystone-device-fp') || undefined,
        lat: parseOptNum(req.get('x-keystone-geo-lat')),
        lon: parseOptNum(req.get('x-keystone-geo-lon')),
        failedAttemptsLast5Min: parseOptNum(req.get('x-keystone-failed-attempts')),
        newCountry: req.get('x-keystone-new-country') === 'true',
      });

      if (result.blocked) {
        res.status(403).json({
          blocked: true,
          error: 'Request automatically blocked by Keystone AI threat detection.',
          assessment: result.assessment,
          alertId: result.alert?.alertId ?? null,
          signature: result.alert?.signature ?? null,
        });
        return;
      }
      next();
    } catch (err) {
      next(err);
    }
  };
}
