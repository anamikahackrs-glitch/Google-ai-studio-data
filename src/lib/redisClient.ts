/**
 * /src/lib/redisClient.ts
 * Zero-dependency Redis RESP2 client (supports redis:// and rediss:// via Node net/tls)
 * for multi-instance sliding-window rate limiting and distributed token revocation checks.
 */

import net from 'node:net';
import tls from 'node:tls';

type RespValue = string | number | null | RespValue[];

function encodeCommand(args: string[]): string {
  let out = `*${args.length}\r\n`;
  for (const arg of args) {
    const buf = Buffer.from(arg, 'utf8');
    out += `$${buf.length}\r\n${arg}\r\n`;
  }
  return out;
}

function parseResp(buf: Buffer, offset = 0): { value: RespValue; nextOffset: number } | null {
  if (offset >= buf.length) return null;
  const prefix = String.fromCharCode(buf[offset]);
  const lineEnd = buf.indexOf('\r\n', offset);
  if (lineEnd === -1) return null;
  const line = buf.subarray(offset + 1, lineEnd).toString('utf8');

  if (prefix === '+') {
    return { value: line, nextOffset: lineEnd + 2 };
  }
  if (prefix === ':') {
    return { value: Number(line), nextOffset: lineEnd + 2 };
  }
  if (prefix === '-') {
    throw new Error(`Redis error: ${line}`);
  }
  if (prefix === '$') {
    const len = Number(line);
    if (len === -1) return { value: null, nextOffset: lineEnd + 2 };
    const start = lineEnd + 2;
    const end = start + len;
    if (buf.length < end + 2) return null;
    return { value: buf.subarray(start, end).toString('utf8'), nextOffset: end + 2 };
  }
  if (prefix === '*') {
    const count = Number(line);
    if (count === -1) return { value: null, nextOffset: lineEnd + 2 };
    const items: RespValue[] = [];
    let cursor = lineEnd + 2;
    for (let i = 0; i < count; i += 1) {
      const parsed = parseResp(buf, cursor);
      if (!parsed) return null;
      items.push(parsed.value);
      cursor = parsed.nextOffset;
    }
    return { value: items, nextOffset: cursor };
  }
  throw new Error(`Unexpected RESP prefix: ${prefix}`);
}

export interface RedisRateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAtSec: number;
  retryAfterSec: number;
}

export class RedisClient {
  private readonly url: URL | null;
  private readonly timeoutMs: number;
  private lastHealthy: boolean | null = null;
  private lastError: string | null = null;

  constructor(redisUrl?: string, options?: { timeoutMs?: number }) {
    const raw = (redisUrl ?? process.env.REDIS_URL ?? '').trim();
    this.timeoutMs = options?.timeoutMs ?? 2000;
    if (!raw) {
      this.url = null;
      return;
    }
    const parsed = new URL(raw);
    if (parsed.protocol !== 'redis:' && parsed.protocol !== 'rediss:') {
      throw new Error('REDIS_URL must start with redis:// or rediss://.');
    }
    this.url = parsed;
  }

  isConfigured(): boolean {
    return this.url !== null;
  }

  getStatus(): {
    configured: boolean;
    protocol: string | null;
    host: string | null;
    healthy: boolean | null;
    lastError: string | null;
  } {
    return {
      configured: this.url !== null,
      protocol: this.url ? this.url.protocol.replace(':', '') : null,
      host: this.url ? this.url.hostname : null,
      healthy: this.lastHealthy,
      lastError: this.lastError,
    };
  }

  async pipeline(commands: string[][]): Promise<RespValue[]> {
    if (!this.url) {
      throw new Error('REDIS_URL is not configured.');
    }
    const targetUrl = this.url;
    const useTls = targetUrl.protocol === 'rediss:';
    const port = targetUrl.port ? Number(targetUrl.port) : 6379;
    const host = targetUrl.hostname;
    const username = targetUrl.username ? decodeURIComponent(targetUrl.username) : '';
    const password = targetUrl.password ? decodeURIComponent(targetUrl.password) : '';

    const fullCommands: string[][] = [];
    if (password) {
      fullCommands.push(username ? ['AUTH', username, password] : ['AUTH', password]);
    }
    const authCount = fullCommands.length;
    fullCommands.push(...commands);
    const expectedCount = fullCommands.length;

    return new Promise((resolve, reject) => {
      let settled = false;
      let buffer: Buffer<ArrayBufferLike> = Buffer.alloc(0);
      const replies: RespValue[] = [];

      const socket = useTls
        ? tls.connect({ host, port, servername: host, timeout: this.timeoutMs })
        : net.connect({ host, port });

      socket.setTimeout(this.timeoutMs);

      const finish = (err?: Error) => {
        if (settled) return;
        settled = true;
        socket.destroy();
        if (err) {
          this.lastHealthy = false;
          this.lastError = err.message;
          reject(err);
        } else {
          this.lastHealthy = true;
          this.lastError = null;
          resolve(replies.slice(authCount));
        }
      };

      socket.on('error', (err) => finish(err));
      socket.on('timeout', () => finish(new Error('Redis connection timed out.')));

      socket.on('data', (chunk) => {
        try {
          buffer = Buffer.concat([buffer, chunk]);
          while (replies.length < expectedCount) {
            const parsed = parseResp(buffer, 0);
            if (!parsed) break;
            replies.push(parsed.value);
            buffer = buffer.subarray(parsed.nextOffset);
          }
          if (replies.length >= expectedCount) {
            finish();
          }
        } catch (err) {
          finish(err instanceof Error ? err : new Error('Failed to parse Redis response.'));
        }
      });

      socket.on(useTls ? 'secureConnect' : 'connect', () => {
        const payload = fullCommands.map(encodeCommand).join('');
        socket.write(payload);
      });
    });
  }

  async ping(): Promise<boolean> {
    if (!this.url) return false;
    try {
      const [res] = await this.pipeline([['PING']]);
      return res === 'PONG';
    } catch {
      return false;
    }
  }

  async get(key: string): Promise<string | null> {
    const [res] = await this.pipeline([['GET', key]]);
    return typeof res === 'string' ? res : null;
  }

  async set(key: string, value: string, ttlSec?: number): Promise<boolean> {
    const cmd = ttlSec ? ['SET', key, value, 'EX', String(Math.max(1, Math.floor(ttlSec)))] : ['SET', key, value];
    const [res] = await this.pipeline([cmd]);
    return res === 'OK';
  }

  async checkRateLimit(params: {
    key: string;
    limit: number;
    windowSec?: number;
  }): Promise<RedisRateLimitResult> {
    const windowSec = params.windowSec ?? 60;
    const nowSec = Math.floor(Date.now() / 1000);
    const bucket = Math.floor(nowSec / windowSec);
    const resetAtSec = (bucket + 1) * windowSec;
    const redisKey = `keystone:rl:${params.key}:${bucket}`;

    const [countVal] = await this.pipeline([
      ['INCR', redisKey],
      ['EXPIRE', redisKey, String(windowSec + 5)],
    ]);
    const count = typeof countVal === 'number' ? countVal : 1;
    const allowed = count <= params.limit;
    return {
      allowed,
      limit: params.limit,
      remaining: Math.max(0, params.limit - count),
      resetAtSec,
      retryAfterSec: allowed ? 0 : Math.max(1, resetAtSec - nowSec),
    };
  }
}
