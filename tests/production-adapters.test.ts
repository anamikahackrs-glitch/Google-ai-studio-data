import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import crypto from 'node:crypto';
import { KmsProvider, isCloudKmsEnvelope, isValidGcpKmsResource } from '../src/crypto/kmsProvider.ts';
import { RedisClient } from '../src/lib/redisClient.ts';
import { sendAlertEmail } from '../src/lib/emailSender.ts';
import { EncryptedPersistentStore } from '../src/auth-idp/persistentStore.ts';

describe('Production Infrastructure Adapters (Cloud KMS, Redis, Email)', () => {
  it('validates GCP Cloud KMS resource names and roundtrips envelope seal/unseal via KMS REST', async () => {
    const resource =
      'projects/bubbly-producer-ntpdm/locations/global/keyRings/keystone/cryptoKeys/master-kek';
    assert.equal(isValidGcpKmsResource(resource), true);
    assert.equal(isValidGcpKmsResource('https://evil.example.com/key'), false);

    const fakeKey = crypto.randomBytes(32);
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      assert.ok(url.startsWith('https://cloudkms.googleapis.com/v1/'));
      const body = JSON.parse(String(init?.body || '{}')) as {
        plaintext?: string;
        ciphertext?: string;
      };
      if (url.endsWith(':encrypt')) {
        const iv = crypto.randomBytes(12);
        const c = crypto.createCipheriv('aes-256-gcm', fakeKey, iv);
        const ct = Buffer.concat([c.update(Buffer.from(body.plaintext!, 'base64')), c.final()]);
        const blob = Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64');
        return new Response(JSON.stringify({ ciphertext: blob }), { status: 200 });
      }
      if (url.endsWith(':decrypt')) {
        const raw = Buffer.from(body.ciphertext!, 'base64');
        const iv = raw.subarray(0, 12);
        const tag = raw.subarray(12, 28);
        const ct = raw.subarray(28);
        const d = crypto.createDecipheriv('aes-256-gcm', fakeKey, iv);
        d.setAuthTag(tag);
        const pt = Buffer.concat([d.update(ct), d.final()]).toString('base64');
        return new Response(JSON.stringify({ plaintext: pt }), { status: 200 });
      }
      return new Response('not found', { status: 404 });
    };

    const provider = new KmsProvider({
      gcpKeyResource: resource,
      gcpAccessToken: 'test-iam-token',
      fetchImpl: mockFetch,
    });
    assert.equal(provider.getKind(), 'gcp-cloud-kms');

    const sealed = await provider.seal(JSON.stringify({ secret: 'top-secret-value' }));
    assert.equal(isCloudKmsEnvelope(sealed), true);
    assert.ok(!JSON.stringify(sealed).includes('top-secret-value'));

    const unsealed = await provider.unseal(sealed);
    assert.deepEqual(JSON.parse(unsealed), { secret: 'top-secret-value' });
  });

  it('persists local KMS key stably across EncryptedPersistentStore instances', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-kms-'));
    try {
      const store1 = new EncryptedPersistentStore({ baseDir: tmpDir });
      const s1 = store1.defaultState();
      s1.webhookConfig.alertEmail = 'secops@example.com';
      await store1.save(s1);

      const store2 = new EncryptedPersistentStore({ baseDir: tmpDir });
      const s2 = await store2.load();
      assert.equal(s2.webhookConfig.alertEmail, 'secops@example.com');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('executes real RESP2 PING, GET/SET, and multi-instance sliding-window rate limiting', async () => {
    const kv = new Map<string, string>();
    const server = net.createServer((socket) => {
      let buf = '';
      socket.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        while (buf.length > 0 && buf[0] === '*') {
          const lines = buf.split('\r\n');
          const count = Number(lines[0].slice(1));
          const needed = 1 + count * 2;
          if (lines.length < needed + 1) break;
          const args: string[] = [];
          for (let i = 0; i < count; i += 1) {
            args.push(lines[2 + i * 2]);
          }
          const consumed = lines.slice(0, needed).join('\r\n') + '\r\n';
          buf = buf.slice(consumed.length);

          const cmd = args[0].toUpperCase();
          if (cmd === 'PING') socket.write('+PONG\r\n');
          else if (cmd === 'SET') {
            kv.set(args[1], args[2]);
            socket.write('+OK\r\n');
          } else if (cmd === 'GET') {
            const val = kv.get(args[1]);
            if (val === undefined) socket.write('$-1\r\n');
            else socket.write(`$${Buffer.byteLength(val)}\r\n${val}\r\n`);
          } else if (cmd === 'INCR') {
            const next = Number(kv.get(args[1]) || '0') + 1;
            kv.set(args[1], String(next));
            socket.write(`:${next}\r\n`);
          } else if (cmd === 'EXPIRE') {
            socket.write(':1\r\n');
          } else {
            socket.write('-ERR unknown\r\n');
          }
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as net.AddressInfo;
    try {
      const client = new RedisClient(`redis://127.0.0.1:${addr.port}`);
      assert.equal(await client.ping(), true);
      assert.equal(await client.set('ks:test', 'hello', 60), true);
      assert.equal(await client.get('ks:test'), 'hello');

      const r1 = await client.checkRateLimit({ key: 'ks_live_abc', limit: 2, windowSec: 60 });
      const r2 = await client.checkRateLimit({ key: 'ks_live_abc', limit: 2, windowSec: 60 });
      const r3 = await client.checkRateLimit({ key: 'ks_live_abc', limit: 2, windowSec: 60 });
      assert.equal(r1.allowed, true);
      assert.equal(r1.remaining, 1);
      assert.equal(r2.allowed, true);
      assert.equal(r2.remaining, 0);
      assert.equal(r3.allowed, false);
      assert.ok(r3.retryAfterSec >= 1);
    } finally {
      server.close();
    }
  });

  it('dispatches real alert emails via Resend API, signed relay webhook, or reports unconfigured honestly', async () => {
    // 1. Unconfigured
    const unconf = await sendAlertEmail({
      to: 'admin@example.com',
      subject: 'Test',
      text: 'Body',
      signingSecret: 'secret',
      resendApiKey: '',
      relayUrl: '',
    });
    assert.equal(unconf.delivered, false);
    assert.equal(unconf.provider, 'unconfigured');

    // 2. Resend API (mocked fetch pinned to api.resend.com)
    const resendRes = await sendAlertEmail({
      to: 'admin@example.com',
      subject: 'Alert',
      text: 'High risk detected',
      signingSecret: 'secret',
      resendApiKey: 're_test_123',
      fromEmail: 'Keystone <alerts@example.com>',
      fetchImpl: async (url, init) => {
        assert.equal(String(url), 'https://api.resend.com/emails');
        const headers = init?.headers as Record<string, string>;
        assert.equal(headers.Authorization, 'Bearer re_test_123');
        return new Response(JSON.stringify({ id: 'email_123' }), { status: 200 });
      },
    });
    assert.equal(resendRes.delivered, true);
    assert.equal(resendRes.provider, 'resend');
    assert.equal(resendRes.id, 'email_123');

    // 3. Signed HTTPS/HTTP email relay webhook
    let receivedSig = '';
    const srv = http.createServer((req, res) => {
      receivedSig = String(req.headers['x-keystone-signature-256'] || '');
      req.resume();
      req.on('end', () => {
        res.writeHead(202, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ accepted: true }));
      });
    });
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const addr = srv.address() as net.AddressInfo;
    try {
      const relayRes = await sendAlertEmail({
        to: 'admin@example.com',
        subject: 'Relay Alert',
        text: 'Body',
        signingSecret: 'my-hmac-secret',
        resendApiKey: '',
        relayUrl: `http://127.0.0.1:${addr.port}/email`,
        allowLoopbackRelayForTest: true,
      });
      assert.equal(relayRes.delivered, true);
      assert.equal(relayRes.provider, 'webhook-relay');
      assert.ok(receivedSig.startsWith('sha256='));
    } finally {
      srv.close();
    }
  });
});
