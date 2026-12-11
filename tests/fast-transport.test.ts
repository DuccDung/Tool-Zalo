import assert from 'node:assert/strict';
import { createSign, generateKeyPairSync, randomBytes } from 'node:crypto';
import { createSecureServer as createH2SecureServer, type Http2Session } from 'node:http2';
import { createServer as createHttpsServer, type Agent as HttpsAgent } from 'node:https';
import type { AddressInfo } from 'node:net';
import { performance } from 'node:perf_hooks';
import { describe, it } from 'node:test';
import {
  FastGroupSender,
  clearDnsCache,
  encodeBase64FormParam,
  fastDecodeAes,
  fastEncodeAes,
  probeBestIpv4,
  selectDiverseIps,
} from '../src/fast-transport.js';
import type { ReplyTarget } from '../src/types.js';

// Load zca-js internal encodeAES / decodeAES directly to guarantee byte-for-byte parity.
const zcaUtils = (await import('../node_modules/zca-js/dist/utils.js')) as {
  encodeAES: (secretKey: string, data: string) => string | null;
  decodeAES: (secretKey: string, data: string) => string | null;
};

function derLen(len: number): Buffer {
  if (len < 128) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function derTag(tag: number, buf: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(buf.length), buf]);
}
function derSeq(...items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}
function derSet(...items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}
function derInt(buf: Buffer): Buffer {
  const b = (buf[0]! & 0x80) !== 0 ? Buffer.concat([Buffer.from([0]), buf]) : buf;
  return derTag(0x02, b);
}
function derBitStr(buf: Buffer): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([0]), buf]));
}
function derOid(bytes: number[]): Buffer {
  return derTag(0x06, Buffer.from(bytes));
}
function derUtcTime(date: Date): Buffer {
  const s = date.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z';
  return derTag(0x17, Buffer.from(s, 'ascii'));
}

function makeSelfSignedCert(): { cert: string; key: string } {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const sigAlg = derSeq(derOid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
  const cn = derSeq(derSet(derSeq(derOid([0x55, 0x04, 0x03]), derTag(0x0c, Buffer.from('127.0.0.1')))));
  const validity = derSeq(
    derUtcTime(new Date(Date.now() - 60_000)),
    derUtcTime(new Date(Date.now() + 86_400_000)),
  );
  const tbs = derSeq(derInt(Buffer.from([1])), sigAlg, cn, validity, cn, spki);
  const sig = createSign('sha256').update(tbs).sign(privateKey);
  const certDer = derSeq(tbs, sigAlg, derBitStr(sig));
  const b64 = certDer.toString('base64').match(/.{1,64}/g)!.join('\n');
  return {
    cert: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

function makeTarget(threadId = '7283910482910482'): ReplyTarget {
  return {
    threadId,
    isGroup: true,
    senderId: '123456',
    senderName: 'Trần Hùng',
    quote: {
      content: '1 khách đi Bắc Giang',
      msgType: 'webchat',
      propertyExt: undefined,
      uidFrom: '123456',
      msgId: '999',
      cliMsgId: 'cli-999',
      ts: String(Date.now()),
      ttl: 0,
    },
  };
}

function waitFor(predicate: () => boolean, timeoutMs = 2000): Promise<void> {
  return new Promise((resolve, reject) => {
    const end = Date.now() + timeoutMs;
    const tick = () => {
      if (predicate()) return resolve();
      if (Date.now() >= end) return reject(new Error('Timed out waiting for condition'));
      setTimeout(tick, 10);
    };
    tick();
  });
}

describe('FastGroupSender native AES parity & speed', () => {
  for (const keyBytes of [16, 24, 32] as const) {
    it(`produces byte-for-byte identical AES-${keyBytes * 8}-CBC output to zca-js`, () => {
      const keyBuf = randomBytes(keyBytes);
      const secretKey = keyBuf.toString('base64');
      const payload = JSON.stringify({
        grid: '7283910482910482',
        message: '@Trần Hùng Em nhận ạ! 1 khách Mỹ Đình đi Bắc Giang 300k',
        clientId: 1796832900000,
        mentionInfo: JSON.stringify([{ pos: 0, uid: '123456', len: 10, type: 0 }]),
        qmsg: '1 khách Mỹ Đình đi Bắc Giang đón ngay 300k 30k',
      });

      const nativeEnc = fastEncodeAes(keyBuf, payload);
      const zcaEnc = zcaUtils.encodeAES(secretKey, payload);
      assert.equal(nativeEnc, zcaEnc);

      assert.equal(fastDecodeAes(keyBuf, nativeEnc), payload);
      assert.equal(zcaUtils.decodeAES(secretKey, nativeEnc), payload);
    });
  }

  it('encrypts + decrypts in well under 1ms per message using native OpenSSL', () => {
    const keyBuf = randomBytes(32);
    const payload = JSON.stringify({ grid: '12345', message: 'ok', ttl: 0 });

    const start = performance.now();
    for (let i = 0; i < 500; i++) {
      const enc = fastEncodeAes(keyBuf, payload);
      const dec = fastDecodeAes(keyBuf, enc);
      assert.equal(dec.length, payload.length);
    }
    const elapsedMs = performance.now() - start;
    const perOpMs = elapsedMs / 500;
    assert.equal(perOpMs < 1, true, `Expected <1ms per roundtrip, got ${perOpMs.toFixed(3)}ms`);
  });

  it('returns null safely when API lacks live Zalo context', () => {
    const fakeApi = { getContext: () => ({}) } as never;
    assert.equal(FastGroupSender.tryCreate(fakeApi), null);
  });

  it('multiplexes concurrent quote-only "ok" replies over 1 hot HTTP/2 session and rotates cleanly on GOAWAY', async () => {
    const { cert, key } = makeSelfSignedCert();
    const keyBuf = randomBytes(32);
    const receivedPayloads: Array<{
      message: string;
      grid: string;
      qmsgId?: string;
      qmsgCliId?: string;
      qmsgOwner?: string;
      qmsg?: string;
      qmsgType?: number;
      mentionInfo?: string;
    }> = [];
    const sessions = new Set<Http2Session>();
    let nextId = 1;

    const srv = createH2SecureServer({ cert, key });
    srv.on('session', (sess) => {
      sessions.add(sess);
    });
    srv.on('stream', (stream, headers) => {
      assert.equal(headers[':method'], 'POST');
      assert.equal(headers[':path'], '/api/group/quote?nretry=0&zpw_ver=649&zpw_type=30');
      const chunks: Buffer[] = [];
      stream.on('data', (c: Buffer) => chunks.push(c));
      stream.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        const encParam = new URLSearchParams(body).get('params')!;
        const decoded = JSON.parse(fastDecodeAes(keyBuf, encParam)) as {
          message: string;
          grid: string;
          qmsgId?: string;
          qmsgCliId?: string;
          qmsgOwner?: string;
          qmsg?: string;
          qmsgType?: number;
          mentionInfo?: string;
        };
        receivedPayloads.push(decoded);

        const inner = fastEncodeAes(
          keyBuf,
          JSON.stringify({ error_code: 0, data: { msgId: `h2-msg-${nextId++}` } }),
        );
        stream.respond({ ':status': 200, 'content-type': 'application/json' });
        stream.end(JSON.stringify({ error_code: 0, data: inner }));
      });
    });

    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    const port = (srv.address() as AddressInfo).port;
    const sender = FastGroupSender.createForConfig({
      hostname: '127.0.0.1',
      port,
      origin: `https://127.0.0.1:${port}`,
      quotePath: '/api/group/quote?nretry=0&zpw_ver=649&zpw_type=30',
      sendMsgPath: '/api/group/sendmsg?nretry=0&zpw_ver=649&zpw_type=30',
      keyBuf,
      userAgent: 'TestUA',
      cookieHeader: 'zpsid=test; zpw_sek=abc',
      tlsOptions: { ca: cert, rejectUnauthorized: false },
      h2PingIntervalMs: 60_000,
    });

    try {
      sender.startWarmup();
      await waitFor(() => sender.isHttp2Ready());

      // Fire 3 concurrent quote-only orders simultaneously over the SAME hot HTTP/2 session.
      const [r1, r2, r3] = await Promise.all([
        sender.sendGroupReply(makeTarget('1001'), 'ok', true, false),
        sender.sendGroupReply(makeTarget('1002'), 'ok', true, false),
        sender.sendGroupReply(makeTarget('1003'), 'ok', true, false),
      ]);
      assert.equal(r1.protocol, 'h2');
      assert.equal(r1.reusedSocket, true);
      assert.equal(r2.protocol, 'h2');
      assert.equal(r3.protocol, 'h2');
      assert.equal(sessions.size, 1);
      assert.equal(receivedPayloads.length, 3);
      for (const p of receivedPayloads) {
        assert.equal(p.message, 'ok');
        assert.equal(p.mentionInfo, undefined);
        assert.equal(p.qmsgId, '999');
        assert.equal(p.qmsgCliId, 'cli-999');
        assert.equal(p.qmsgOwner, '123456');
        assert.equal(p.qmsg, '1 khách đi Bắc Giang');
        assert.equal(p.qmsgType, 1);
      }

      // Trigger server GOAWAY -> sender rotates seamlessly to a brand-new H2 session.
      const [firstSession] = [...sessions];
      firstSession!.goaway(0);
      await waitFor(() => sessions.size >= 2 && sender.isHttp2Ready());

      const r4 = await sender.sendGroupReply(makeTarget('1004'), 'ok', true, false);
      assert.equal(r4.protocol, 'h2');
      assert.equal(r4.reusedSocket, true);
      assert.equal(receivedPayloads.length, 4);
      assert.equal(receivedPayloads[3]!.message, 'ok');
      assert.equal(receivedPayloads[3]!.mentionInfo, undefined);
      assert.equal(receivedPayloads[3]!.qmsgId, '999');
    } finally {
      sender.stop();
      for (const s of sessions) s.destroy();
      await new Promise<void>((r) => srv.close(() => r()));
    }
  });

  it('automatically falls back to HTTP/1.1 with quote-only payload when endpoint does not support HTTP/2', async () => {
    const { cert, key } = makeSelfSignedCert();
    const keyBuf = randomBytes(32);
    let warmups = 0;

    const srv = createHttpsServer({ cert, key }, (req, res) => {
      if (req.method === 'GET' && req.url === '/') {
        warmups++;
        res.writeHead(404, { Connection: 'keep-alive' });
        res.end('ok');
        return;
      }
      assert.equal(req.url, '/api/group/quote?nretry=0');
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const encParam = new URLSearchParams(Buffer.concat(chunks).toString('utf8')).get('params')!;
        const decoded = JSON.parse(fastDecodeAes(keyBuf, encParam)) as {
          message: string;
          qmsgId?: string;
          mentionInfo?: string;
        };
        assert.equal(decoded.message, 'ok');
        assert.equal(decoded.qmsgId, '999');
        assert.equal(decoded.mentionInfo, undefined);
        const inner = fastEncodeAes(keyBuf, JSON.stringify({ error_code: 0, data: { msgId: 'h1-msg-1' } }));
        res.writeHead(200, { 'Content-Type': 'application/json', Connection: 'keep-alive' });
        res.end(JSON.stringify({ error_code: 0, data: inner }));
      });
    });

    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    const port = (srv.address() as AddressInfo).port;
    const sender = FastGroupSender.createForConfig({
      hostname: '127.0.0.1',
      port,
      origin: `https://127.0.0.1:${port}`,
      quotePath: '/api/group/quote?nretry=0',
      sendMsgPath: '/api/group/sendmsg?nretry=0',
      keyBuf,
      userAgent: 'TestUA',
      cookieHeader: 'zpsid=test',
      tlsOptions: { ca: cert, rejectUnauthorized: false },
    });

    try {
      sender.startWarmup();
      const agent = Reflect.get(sender, 'agent') as HttpsAgent;
      await waitFor(() => warmups >= 2 && Object.values(agent.freeSockets).some((sockets) => sockets.length > 0));
      const receipt = await sender.sendGroupReply(makeTarget('2001'), 'ok', true, false);
      assert.equal(receipt.protocol, 'h1');
      assert.equal(receipt.reusedSocket, true);
      assert.equal(receipt.msgId, 'h1-msg-1');
    } finally {
      sender.stop();
      srv.closeAllConnections();
      await new Promise<void>((r) => srv.close(() => r()));
    }
  });

  it('resolves loopback cleanly in probeBestIpv4 without stalling', async () => {
    clearDnsCache();
    assert.equal(await probeBestIpv4('127.0.0.1', 443), '127.0.0.1');
    assert.equal(await probeBestIpv4('localhost', 443), '127.0.0.1');
  });

  it('matches encodeURIComponent byte-for-byte in encodeBase64FormParam', () => {
    for (let i = 0; i < 100; i++) {
      const b64 = randomBytes(16 + i).toString('base64');
      const fast = encodeBase64FormParam(b64);
      const expected = Buffer.from(`params=${encodeURIComponent(b64)}`, 'utf8');
      assert.deepEqual(fast, expected);
    }
    const edge = 'abc+/=XYZ+==/';
    assert.equal(encodeBase64FormParam(edge).toString('utf8'), `params=${encodeURIComponent(edge)}`);
  });

  it('selectDiverseIps prefers distinct /24 Zalo edge clusters', () => {
    const zaloIps = ['49.213.114.19', '49.213.114.28', '49.213.95.132', '49.213.95.127', '49.213.95.137'];
    assert.deepEqual(selectDiverseIps(zaloIps, 2), ['49.213.114.19', '49.213.95.132']);
    assert.deepEqual(selectDiverseIps(['10.0.1.5', '10.0.1.9'], 2), ['10.0.1.5', '10.0.1.9']);
    assert.deepEqual(selectDiverseIps(['127.0.0.1', '127.0.0.1'], 2), ['127.0.0.1']);
  });

  it('keeps 2 hot HTTP/2 slots across dual edges with 0ms GOAWAY failover and REFUSED_STREAM retry', async () => {
    const { cert, key } = makeSelfSignedCert();
    const keyBuf = randomBytes(32);
    const sessionsA = new Set<Http2Session>();
    const sessionsB = new Set<Http2Session>();
    let hitsA = 0;
    let hitsB = 0;
    let blockEdge: 'A' | 'B' | null = null;
    let refuseFirstStream = false;
    let disconnectAfterPost = false;

    const makeServer = (
      label: 'A' | 'B',
      sessSet: Set<Http2Session>,
      onHit: () => void,
    ) => {
      const srv = createH2SecureServer({ cert, key });
      srv.on('session', (sess) => {
        sess.on('error', () => {});
        if (blockEdge === label) {
          sess.destroy();
          return;
        }
        sessSet.add(sess);
      });
      srv.on('stream', (stream) => {
        stream.on('error', () => {});
        if (refuseFirstStream) {
          refuseFirstStream = false;
          stream.close(7); // NGHTTP2_REFUSED_STREAM
          return;
        }
        onHit();
        const chunks: Buffer[] = [];
        stream.on('data', (c: Buffer) => chunks.push(c));
        stream.on('end', () => {
          const encParam = new URLSearchParams(Buffer.concat(chunks).toString('utf8')).get('params')!;
          const decoded = JSON.parse(fastDecodeAes(keyBuf, encParam)) as { message: string; qmsgId?: string };
          assert.equal(decoded.message, 'ok');
          assert.equal(decoded.qmsgId, '999');
          if (disconnectAfterPost) {
            disconnectAfterPost = false;
            stream.close(8); // CANCEL after the server has received the POST.
            return;
          }
          const inner = fastEncodeAes(keyBuf, JSON.stringify({ error_code: 0, data: { msgId: `dual-${label}-${Date.now()}` } }));
          stream.respond({ ':status': 200, 'content-type': 'application/json' });
          stream.end(JSON.stringify({ error_code: 0, data: inner }));
        });
      });
      return srv;
    };

    const srvA = makeServer('A', sessionsA, () => hitsA++);
    const srvB = makeServer('B', sessionsB, () => hitsB++);

    await Promise.all([
      new Promise<void>((r) => srvA.listen(0, '127.0.0.1', r)),
      new Promise<void>((r) => srvB.listen(0, '127.0.0.1', r)),
    ]);
    const portA = (srvA.address() as AddressInfo).port;
    const portB = (srvB.address() as AddressInfo).port;

    const sender = FastGroupSender.createForConfig({
      hostname: '127.0.0.1',
      port: portA,
      origin: `https://127.0.0.1:${portA}`,
      quotePath: '/api/group/quote?nretry=0&zpw_ver=649&zpw_type=30',
      sendMsgPath: '/api/group/sendmsg?nretry=0&zpw_ver=649&zpw_type=30',
      keyBuf,
      userAgent: 'TestUA',
      cookieHeader: 'zpsid=test',
      tlsOptions: { ca: cert, rejectUnauthorized: false },
      edgeEndpoints: [
        { host: '127.0.0.1', port: portA, label: 'edge-A' },
        { host: '127.0.0.1', port: portB, label: 'edge-B' },
      ],
      h2PingIntervalMs: 60_000,
    });

    try {
      sender.startWarmup();
      await waitFor(() => sender.getReadySlotCount() === 2 && sender.getPingRttMs() !== null);

      // 1. First reply succeeds over hot H2 and reports edgeIp + pingRttMs.
      const r1 = await sender.sendGroupReply(makeTarget('3001'), 'ok', true, false);
      assert.equal(r1.protocol, 'h2');
      assert.equal(r1.reusedSocket, true);
      assert.equal(r1.edgeIp === 'edge-A' || r1.edgeIp === 'edge-B', true);
      assert.equal(typeof r1.pingRttMs, 'number');

      // 2. Trigger GOAWAY on whichever edge served r1 while it briefly rejects reconnects
      //    -> next send immediately routes to the peer hot H2 edge (0ms downtime, reusedSocket=true).
      const failedLabel = r1.edgeIp === 'edge-A' ? 'A' : 'B';
      const activeSet = failedLabel === 'A' ? sessionsA : sessionsB;
      const expectedPeer = failedLabel === 'A' ? 'edge-B' : 'edge-A';
      blockEdge = failedLabel;
      for (const s of activeSet) s.goaway(0);
      await waitFor(() => sender.getActiveEdgeIps().length === 1 && sender.getActiveEdgeIps()[0] === expectedPeer);

      const r2 = await sender.sendGroupReply(makeTarget('3002'), 'ok', true, false);
      assert.equal(r2.protocol, 'h2');
      assert.equal(r2.reusedSocket, true);
      assert.equal(r2.edgeIp, expectedPeer);

      // 3. Unblock peer edge so both slots are hot again, then refuse the very first stream
      //    -> must transparently fail over to the hot peer H2 slot (still H2, never duplicated).
      blockEdge = null;
      await waitFor(() => sender.getReadySlotCount() === 2);
      refuseFirstStream = true;
      const beforeTotal = hitsA + hitsB;
      const r3 = await sender.sendGroupReply(makeTarget('3003'), 'ok', true, false);
      assert.equal(r3.protocol, 'h2');
      assert.equal(r3.reusedSocket, true);
      assert.equal(refuseFirstStream, false);
      assert.equal(hitsA + hitsB, beforeTotal + 1); // Exactly 1 accepted message, never duplicated!
      assert.deepEqual(r3.attempts?.map((attempt) => attempt.outcome), ['retryable', 'confirmed']);
      assert.equal(r3.attempts?.[0]?.retryReason, 'h2-refused-stream');

      const beforeDisconnect = hitsA + hitsB;
      disconnectAfterPost = true;
      await assert.rejects(sender.sendGroupReply(makeTarget('3004'), 'ok'), (error: unknown) => {
        const failure = error as { outcome: string; attempts: Array<{ outcome: string }> };
        assert.equal(failure.outcome, 'unknown');
        assert.deepEqual(failure.attempts.map((attempt) => attempt.outcome), ['unknown']);
        return true;
      });
      assert.equal(hitsA + hitsB, beforeDisconnect + 1);

      const target = makeTarget('3005');
      target.quote.cliMsgId = '';
      await assert.rejects(sender.sendGroupReply(target, 'ok'), { outcome: 'rejected' });
      assert.equal(hitsA + hitsB, beforeDisconnect + 1);
    } finally {
      sender.stop();
      for (const s of sessionsA) s.destroy();
      for (const s of sessionsB) s.destroy();
      await Promise.all([
        new Promise<void>((r) => srvA.close(() => r())),
        new Promise<void>((r) => srvB.close(() => r())),
      ]);
    }
  });

  it('reevaluates an idle HTTP/2 edge when its reply latency changes', async (t) => {
    const { cert, key } = makeSelfSignedCert();
    const keyBuf = randomBytes(32);
    const delays = [35, 35];
    const hits = [0, 0];
    const response = JSON.stringify({ error_code: 0, data: fastEncodeAes(keyBuf, JSON.stringify({
      error_code: 0, data: { msgId: 'confirmed' },
    })) });
    const servers = delays.map((_, index) => {
      const server = createH2SecureServer({ cert, key });
      server.on('stream', (stream) => {
        stream.on('error', () => {});
        stream.on('end', () => {
          hits[index] = hits[index]! + 1;
          setTimeout(() => {
            if (stream.destroyed || stream.closed) return;
            stream.respond({ ':status': 200 });
            stream.end(response);
          }, delays[index]);
        });
        stream.resume();
      });
      return server;
    });
    await Promise.all(servers.map((server) => new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))));
    const endpoints = servers.map((server, index) => ({
      host: '127.0.0.1', port: (server.address() as AddressInfo).port, label: `edge-${index}`,
    }));
    const sender = FastGroupSender.createForConfig({
      hostname: '127.0.0.1', port: endpoints[0]!.port, origin: `https://127.0.0.1:${endpoints[0]!.port}`,
      quotePath: '/quote', sendMsgPath: '/send', keyBuf, userAgent: 'TestUA', cookieHeader: 'zpsid=test',
      tlsOptions: { ca: cert, rejectUnauthorized: false }, edgeEndpoints: endpoints,
    });
    const realNow = performance.now.bind(performance);
    let elapsedMs = 0;
    t.mock.method(performance, 'now', () => realNow() + elapsedMs);
    try {
      sender.startWarmup();
      await waitFor(() => sender.getReadySlotCount() === 2 && sender.getPingRttMs() !== null);
      const send = () => sender.sendGroupReply(makeTarget(), 'ok');
      const first = await send();
      const active = endpoints.findIndex((edge) => edge.label === first.edgeIp);
      assert.notEqual(active, -1);
      const standby = 1 - active;
      delays[active] = 5;
      delays[standby] = 100;
      assert.equal((await send()).edgeIp, endpoints[standby]!.label);
      elapsedMs += 31_000;
      assert.equal((await send()).edgeIp, endpoints[active]!.label);

      // The standby's last reply is older than a minute. The active route has recent samples.
      elapsedMs += 31_000;
      delays[active] = 45;
      delays[standby] = 5;
      const before = hits[0]! + hits[1]!;
      const replies = [];
      for (let i = 0; i < 12; i++) {
        replies.push(await send());
      }
      const durations = replies.map((reply) => reply.attempts![0]!.totalMs).sort((a, b) => a - b);
      t.diagnostic(`12 replies after the route change: p50 ${durations[5]!.toFixed(2)} ms, p95 ${durations[11]!.toFixed(2)} ms`);
      assert.equal(hits[0]! + hits[1]! - before, replies.length);
      assert.ok(replies.every((reply) => reply.edgeIp === endpoints[standby]!.label));
    } finally {
      sender.stop();
      await Promise.all(servers.map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
    }
  });
});
