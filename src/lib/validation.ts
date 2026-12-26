/**
 * Shared validation constants synchronized verbatim with firebase-blueprint.json
 * and firestore.rules so client payloads always satisfy strict schema checks.
 */

export const ID_PATTERN = /^[a-zA-Z0-9_-]+$/;
export const URL_PATTERN = /^https?:\/\/.+/;
export const KEY_PREFIX_PATTERN = /^(sk|ks)_(live|test)_[a-zA-Z0-9]+$/;
export const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/;

export const LIMITS = {
  maxIdLen: 128,
  maxCatalogIdLen: 80,
  maxAppNameLen: 80,
  maxUrlLen: 512,
  maxScopes: 12,
  maxPermissions: 16,
  maxKeyNameLen: 100,
  maxRateLimit: 1000000,
  maxAllowedIpsLen: 512,
  maxDeviceLabelLen: 120,
  maxVaultLabelLen: 120,
  maxCiphertextLen: 16384,
  maxRoleNameLen: 80,
  maxRoleDescLen: 300,
  maxThreatTitleLen: 160,
  maxThreatSummaryLen: 1500,
  maxThreatActionLen: 800,
  maxAuditActionLen: 100,
  maxAuditTargetLen: 160,
  maxAuditDetailsLen: 1000,
} as const;

export function sanitizeId(raw: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, LIMITS.maxIdLen);
  return cleaned || `id_${Date.now()}`;
}

export function generateSafeId(prefix: string): string {
  const bytes = new Uint8Array(9);
  crypto.getRandomValues(bytes);
  const rand = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return sanitizeId(`${prefix}_${rand}`);
}

export function isValidHttpUrl(url: string): boolean {
  const trimmed = url.trim();
  if (trimmed.length < 8 || trimmed.length > LIMITS.maxUrlLen) return false;
  if (!URL_PATTERN.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function truncate(val: string, maxLen: number): string {
  return val.trim().slice(0, maxLen);
}
