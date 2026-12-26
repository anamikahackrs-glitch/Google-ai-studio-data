/**
 * /src/threat-ai/scoring.ts
 * Deterministic real-time login & API anomaly scoring engine.
 * Evaluates IP velocity, impossible travel (Haversine km/h), device fingerprint drift,
 * and API request rate spikes — triggering automatic blocking above policy thresholds.
 */

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export interface LoginTelemetryEvent {
  lat?: number;
  lon?: number;
  prevLat?: number;
  prevLon?: number;
  minutesSinceLastLogin?: number;
  failedAttemptsLast5Min: number;
  deviceFingerprint: string;
  knownDeviceFingerprints: string[];
  apiRequestsPerMinute: number;
  baselineApiRequestsPerMinute: number;
  newCountry?: boolean;
}

export interface AnomalyAssessment {
  score: number; // 0–100 computed deterministically from concrete signals
  level: RiskLevel;
  autoBlock: boolean;
  reasons: string[];
  travelSpeedKmh: number | null;
}

export function haversineDistanceKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const R = 6371;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

const THRESHOLD_SCORE: Record<RiskLevel, number> = {
  low: 25,
  medium: 45,
  high: 70,
  critical: 88,
};

export function scoreLoginAnomaly(
  event: LoginTelemetryEvent,
  autoBlockThreshold: RiskLevel = 'high'
): AnomalyAssessment {
  let score = 0;
  const reasons: string[] = [];
  let travelSpeedKmh: number | null = null;

  // 1. Impossible travel detection
  if (
    typeof event.lat === 'number' &&
    typeof event.lon === 'number' &&
    typeof event.prevLat === 'number' &&
    typeof event.prevLon === 'number' &&
    typeof event.minutesSinceLastLogin === 'number' &&
    event.minutesSinceLastLogin > 0
  ) {
    const dist = haversineDistanceKm(event.prevLat, event.prevLon, event.lat, event.lon);
    travelSpeedKmh = Math.round(dist / (event.minutesSinceLastLogin / 60));
    if (dist > 500 && travelSpeedKmh > 900) {
      score += 45;
      reasons.push(`Impossible travel detected (~${Math.round(dist)} km at ${travelSpeedKmh} km/h).`);
    } else if (dist > 300 && travelSpeedKmh > 400) {
      score += 20;
      reasons.push(`Rapid geographic jump (~${Math.round(dist)} km in ${event.minutesSinceLastLogin}m).`);
    }
  }

  // 2. Credential stuffing / IP velocity
  if (event.failedAttemptsLast5Min >= 10) {
    score += 40;
    reasons.push(`High failed-login velocity (${event.failedAttemptsLast5Min} failures in 5 min).`);
  } else if (event.failedAttemptsLast5Min >= 4) {
    score += 22;
    reasons.push(`Elevated failed-login count (${event.failedAttemptsLast5Min} failures in 5 min).`);
  }

  // 3. Device fingerprint drift
  if (
    event.knownDeviceFingerprints.length > 0 &&
    !event.knownDeviceFingerprints.includes(event.deviceFingerprint)
  ) {
    score += 18;
    reasons.push('Unrecognized device fingerprint compared to trusted device list.');
  }

  // 4. API request spike
  if (event.baselineApiRequestsPerMinute > 0) {
    const ratio = event.apiRequestsPerMinute / event.baselineApiRequestsPerMinute;
    if (ratio >= 8) {
      score += 32;
      reasons.push(`Severe API traffic spike (${ratio.toFixed(1)}× baseline rate).`);
    } else if (ratio >= 3) {
      score += 15;
      reasons.push(`Elevated API traffic (${ratio.toFixed(1)}× baseline rate).`);
    }
  }

  // 5. New country flag
  if (event.newCountry) {
    score += 12;
    reasons.push('Authentication originating from a new country.');
  }

  const clamped = Math.min(100, score);
  const level: RiskLevel =
    clamped >= 80 ? 'critical' : clamped >= 55 ? 'high' : clamped >= 25 ? 'medium' : 'low';
  const autoBlock = clamped >= THRESHOLD_SCORE[autoBlockThreshold];

  return {
    score: clamped,
    level,
    autoBlock,
    reasons: reasons.length ? reasons : ['All login and API velocity signals within expected baseline.'],
    travelSpeedKmh,
  };
}
