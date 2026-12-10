import assert from 'node:assert/strict';
import { createCipheriv, randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { describe, it } from 'node:test';
import { deflateSync, gzipSync } from 'node:zlib';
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
  it('preserves 64-bit integer IDs verbatim without mutating long numbers in text content', () => {
    const raw =
      '{"data":{"groupMsgs":[{"msgId":7483920193847562915,"cliMsgId":1796890000123,"uidFrom":212811608480241957,"idTo":"987654321098765432","content":"stk: 123456789012345678, HN->HP 400k"}]}}';
    const parsed = safeParseZaloJson(raw) as {
      data: {
        groupMsgs: Array<{ msgId: string; cliMsgId: number; uidFrom: string; idTo: string; content: string }>;
      };
    };
    const msg = parsed.data.groupMsgs[0]!;
    assert.equal(msg.msgId, '7483920193847562915');
    assert.equal(msg.uidFrom, '212811608480241957');
    assert.equal(msg.cliMsgId, 1796890000123);
    assert.equal(msg.content, 'stk: 123456789012345678, HN->HP 400k');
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

  it('decodes encrypted+compressed encrypt=2 WS frames in well under 0.5ms per message', () => {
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
    const env = { encrypt: 2, data: encryptZaloWsPayload(keyBuf, jsonText, 'gzip') };

    for (let i = 0; i < 20; i++) fastDecodeWsEvent(env, keyBuf);
    const t0 = performance.now();
    for (let i = 0; i < 500; i++) fastDecodeWsEvent(env, keyBuf);
    const perMsgMs = (performance.now() - t0) / 500;
    assert.equal(perMsgMs < 0.5, true, `Expected <0.5ms/msg, got ${perMsgMs.toFixed(3)}ms`);
  });
});
