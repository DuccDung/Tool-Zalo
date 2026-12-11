import assert from 'node:assert/strict';
import { createCipheriv, randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { performance } from 'node:perf_hooks';
import { describe, it } from 'node:test';
import { deflateSync, gzipSync } from 'node:zlib';
import { WebSocketServer } from 'ws';
import {
  FastZaloListener,
  buildWsPingFrame,
  fastDecodeWsEvent,
  gcmAlgorithmForKey,
  parseWsHeader,
  safeParseZaloJson,
} from '../src/fast-ws-listener.js';
import type { IncomingMessage } from '../src/types.js';

const zcaUtils = (await import('../node_modules/zca-js/dist/utils.js')) as {
  decodeEventData: (parsed: { data: string; encrypt: number }, cipherKey?: string) => Promise<unknown>;
};

function makeWsFrame(version: number, cmd: number, subCmd: number, payload: string): Buffer {
  const body = Buffer.from(payload, 'utf8');
  const frame = Buffer.allocUnsafe(4 + body.length);
  frame.writeUInt8(version, 0);
  frame.writeUInt16LE(cmd, 1);
  frame.writeUInt8(subCmd, 3);
  body.copy(frame, 4);
  return frame;
}

function encryptZaloWsPayload(keyBuf: Buffer, jsonText: string, mode: 'none' | 'zlib' | 'gzip'): string {
  const iv = randomBytes(16);
  const aad = randomBytes(16);
  const raw = Buffer.from(jsonText, 'utf8');
  const plain = mode === 'gzip' ? gzipSync(raw) : mode === 'zlib' ? deflateSync(raw) : raw;
  const cipher = createCipheriv(gcmAlgorithmForKey(keyBuf), keyBuf, iv, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  return encodeURIComponent(Buffer.concat([iv, aad, ct, tag]).toString('base64'));
}

describe('FastZaloListener native WS decode & frame filtering', () => {
  it('preserves 64-bit integer IDs verbatim across both fast-path and reviver-path without mutating text', () => {
    const rawWithUnsafeInts =
      '{"data":{"groupMsgs":[{"msgId":7483920193847562915,"cliMsgId":1796890000123,"uidFrom":212811608480241957,"idTo":"987654321098765432","arr":[9007199254740993],"content":"stk: 123456789012345678, HN->HP 400k"}]}}';
    const parsed = safeParseZaloJson(rawWithUnsafeInts) as {
      data: {
        groupMsgs: Array<{
          msgId: string;
          cliMsgId: number;
          uidFrom: string;
          idTo: string;
          arr: string[];
          content: string;
        }>;
      };
    };
    const msg = parsed.data.groupMsgs[0]!;
    assert.equal(msg.msgId, '7483920193847562915');
    assert.equal(msg.uidFrom, '212811608480241957');
    assert.equal(msg.cliMsgId, 1796890000123);
    assert.deepEqual(msg.arr, ['9007199254740993']);
    assert.equal(msg.content, 'stk: 123456789012345678, HN->HP 400k');

    // Fast-path: quoted string IDs skip the reviver and stay pure C++ JSON.parse.
    const rawQuoted =
      '{"data":{"groupMsgs":[{"msgId":"7483920193847562915","uidFrom":"212811608480241957","content":"7h30 Ha Long 250k"}]}}';
    const parsedFast = safeParseZaloJson(rawQuoted) as {
      data: { groupMsgs: Array<{ msgId: string; uidFrom: string; content: string }> };
    };
    assert.equal(parsedFast.data.groupMsgs[0]!.msgId, '7483920193847562915');
    assert.equal(parsedFast.data.groupMsgs[0]!.content, '7h30 Ha Long 250k');
  });

  for (const keyBytes of [16, 24, 32] as const) {
    it(`matches zca-js decodeEventData across encrypt modes 0..3 (${keyBytes * 8}-bit AES-GCM)`, async () => {
      const keyBuf = randomBytes(keyBytes);
      const keyB64 = keyBuf.toString('base64');
      const jsonText = JSON.stringify({
        data: {
          groupMsgs: [
            {
              msgId: '7483920193847562915',
              cliMsgId: '1796890000123',
              uidFrom: '212811608480241957',
              idTo: '987654321098765432',
              dName: 'Trần Hùng',
              content: '1 khách Mỹ Đình đi Hải Phòng 400k bao trọn gói',
              ts: '1796890000123',
              msgType: 'webchat',
              ttl: 0,
            },
          ],
        },
      });

      const envelopes = [
        { encrypt: 0, data: jsonText },
        { encrypt: 1, data: deflateSync(Buffer.from(jsonText, 'utf8')).toString('base64') },
        { encrypt: 1, data: gzipSync(Buffer.from(jsonText, 'utf8')).toString('base64') },
        { encrypt: 2, data: encryptZaloWsPayload(keyBuf, jsonText, 'zlib') },
        { encrypt: 2, data: encryptZaloWsPayload(keyBuf, jsonText, 'gzip') },
        { encrypt: 3, data: encryptZaloWsPayload(keyBuf, jsonText, 'none') },
      ];

      for (const env of envelopes) {
        const nativeOut = fastDecodeWsEvent(env, keyBuf);
        const zcaOut = await zcaUtils.decodeEventData(env, keyB64);
        assert.deepEqual(nativeOut, JSON.parse(JSON.stringify(zcaOut)));
      }
    });
  }

  it('handles cipher handshake, emits group messages synchronously, drops noise frames, and catches kick 3000', () => {
    const listener = new FastZaloListener({
      wsUrls: ['wss://ws.example.test'],
      cookie: 'zpsid=test',
      userAgent: 'UA',
      apiVersion: 649,
      apiType: 30,
      pingIntervalMs: 30_000,
    });

    const received: Array<Omit<IncomingMessage, 'ownerId' | 'botId' | 'botAccountId'>> = [];
    const errors: unknown[] = [];
    const closedCodes: number[] = [];

    listener.on({
      connected: () => {},
      closed: (code) => closedCodes.push(code),
      error: (err) => errors.push(err),
      message: (msg) => received.push(msg),
    });

    // 1. Key handshake (cmd=1, subCmd=1).
    const keyBuf = randomBytes(32);
    listener.processFrame(makeWsFrame(1, 1, 1, JSON.stringify({ key: keyBuf.toString('base64') })));

    // 2. Noise frames (522 seen/delivered, 602 typing, 612 reaction, 601 control, 501 DM) must be ignored
    //    without even attempting JSON/crypto parsing (proven by passing invalid payload text).
    for (const noiseCmd of [522, 502, 602, 612, 601, 501, 610, 611, 2]) {
      listener.processFrame(makeWsFrame(1, noiseCmd, 0, 'NOT_VALID_JSON_IGNORED'));
    }
    assert.equal(errors.length, 0);
    assert.equal(received.length, 0);

    // 3. Real group message batch (cmd=521, subCmd=0) including 1 self, 1 undo, and 1 real order.
    const batchJson =
      '{"data":{"groupMsgs":[' +
      '{"msgId":"1","cliMsgId":"c1","uidFrom":"0","idTo":"1001","dName":"Self","content":"ok","ts":"1796890000100","msgType":"webchat","ttl":0},' +
      '{"msgId":"2","cliMsgId":"c2","uidFrom":"555","idTo":"1001","dName":"A","content":{"deleteMsg":1},"ts":"1796890000101","msgType":"webchat","ttl":0},' +
      '{"msgId":7483920193847562919,"cliMsgId":"c3","uidFrom":"888001","idTo":"1001","dName":"Nhà xe Minh","content":"HN đi Bắc Giang 300k","ts":"1796890000102","msgType":"webchat","ttl":0}' +
      ']}}';
    const encryptedEnvelope = JSON.stringify({
      encrypt: 2,
      data: encryptZaloWsPayload(keyBuf, batchJson, 'gzip'),
    });
    listener.processFrame(makeWsFrame(1, 521, 0, encryptedEnvelope));

    assert.equal(errors.length, 0);
    assert.equal(received.length, 1);
    assert.equal(received[0]!.msgId, '7483920193847562919');
    assert.equal(received[0]!.threadId, '1001');
    assert.equal(received[0]!.senderId, '888001');
    assert.equal(received[0]!.content, 'HN đi Bắc Giang 300k');
    assert.equal(typeof received[0]!.wsArrivedAt, 'number');
    assert.equal(typeof received[0]!.decodeMs, 'number');

    // 4. Duplicate connection kick (cmd=3000, subCmd=0).
    listener.processFrame(makeWsFrame(1, 3000, 0, '{}'));
    assert.deepEqual(closedCodes, [3000]);
  });

  it('builds exact 4-byte binary ping frame matching Zalo WS protocol', () => {
    const frame = buildWsPingFrame(1700000000000);
    assert.deepEqual(parseWsHeader(frame), [1, 2, 1]);
    assert.equal(frame.toString('utf8', 4), '{"eventId":1700000000000}');
  });

  it('decodes encrypted+compressed encrypt=2 WS frames in well under 0.5ms per message (both raw and %-encoded)', () => {
    const keyBuf = randomBytes(32);
    const jsonText = JSON.stringify({
      data: {
        groupMsgs: [
          {
            msgId: '7483920193847562915',
            uidFrom: '212811608480241957',
            idTo: '987654321098765432',
            content: '1 khách Thanh Xuân đi Nội Bài 250k đón ngay',
            ts: '1796890000123',
          },
        ],
      },
    });
    const encodedData = encryptZaloWsPayload(keyBuf, jsonText, 'gzip');
    const rawB64Data = decodeURIComponent(encodedData);
    assert.deepEqual(
      fastDecodeWsEvent({ encrypt: 2, data: rawB64Data }, keyBuf),
      fastDecodeWsEvent({ encrypt: 2, data: encodedData }, keyBuf),
    );

    const env = { encrypt: 2, data: encodedData };
    for (let i = 0; i < 20; i++) fastDecodeWsEvent(env, keyBuf);
    const t0 = performance.now();
    for (let i = 0; i < 500; i++) fastDecodeWsEvent(env, keyBuf);
    const perMsgMs = (performance.now() - t0) / 500;
    assert.equal(perMsgMs < 0.5, true, `Expected <0.5ms/msg, got ${perMsgMs.toFixed(3)}ms`);
  });

  it('probes and ranks wsUrls by reachability/RTT before opening socket and cancels cleanly on stop()', async () => {
    const wss = new WebSocketServer({ host: '127.0.0.1', port: 0 });
    await new Promise<void>((r) => wss.once('listening', r));
    const livePort = (wss.address() as AddressInfo).port;

    // Reserve and immediately close a dead port so probe gets instant ECONNREFUSED.
    const deadWss = new WebSocketServer({ host: '127.0.0.1', port: 0 });
    await new Promise<void>((r) => deadWss.once('listening', r));
    const deadPort = (deadWss.address() as AddressInfo).port;
    await new Promise<void>((r) => deadWss.close(() => r()));

    const deadUrl = `ws://127.0.0.1:${deadPort}/ws`;
    const liveUrl = `ws://127.0.0.1:${livePort}/ws?ticket=fixture`;
    wss.on('connection', (client) => {
      const groupMsgs = [
        { msgId: '1', uidFrom: '100', idTo: '200', content: 'order', ts: Date.now() - 25 },
        { msgId: '2', uidFrom: '100', idTo: '200', content: 'order', ts: 'invalid' },
      ];
      client.send(makeWsFrame(1, 521, 0, JSON.stringify({ encrypt: 0, data: JSON.stringify({ data: { groupMsgs } }) })));
    });

    const listener = new FastZaloListener({
      wsUrls: [deadUrl, liveUrl],
      cookie: 'zpsid=test',
      userAgent: 'UA',
      apiVersion: 649,
      apiType: 30,
      pingIntervalMs: 30_000,
      probeTimeoutMs: 400,
    });

    let connected = false;
    const received: Array<Omit<IncomingMessage, 'ownerId' | 'botId' | 'botAccountId'>> = [];
    listener.on({
      connected: () => {
        connected = true;
      },
      closed: () => {},
      error: () => {},
      message: (msg) => received.push(msg),
    });

    try {
      listener.start();
      const deadline = Date.now() + 2000;
      while (received.length < 2 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 15));
      }
      assert.equal(connected, true);
      assert.equal(listener.getOrderedWsUrls()[0], liveUrl);
      assert.equal(received.length, 2);
      assert.equal(received[0]!.wsEndpoint, `127.0.0.1:${livePort} (127.0.0.1)`);
      assert.ok(received[0]!.wsLagMs! >= 25);
      assert.equal(received[1]!.wsLagMs, null);
    } finally {
      listener.stop();
      await new Promise<void>((r) => wss.close(() => r()));
    }
  });
});
