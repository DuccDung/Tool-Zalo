import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { describe, it } from 'node:test';
import { FastGroupSender, fastDecodeAes, fastEncodeAes } from '../src/fast-transport.js';

// Load zca-js internal encodeAES / decodeAES directly to guarantee byte-for-byte parity.
const zcaUtils = (await import('../node_modules/zca-js/dist/utils.js')) as {
  encodeAES: (secretKey: string, data: string) => string | null;
  decodeAES: (secretKey: string, data: string) => string | null;
};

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
    const payload = JSON.stringify({ grid: '12345', message: '@Khách Em nhận ạ!', ttl: 0 });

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
});
