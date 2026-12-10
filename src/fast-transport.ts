import { createCipheriv, createDecipheriv } from 'node:crypto';
import { lookup as dnsLookup, type LookupAddress } from 'node:dns';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import type { Socket } from 'node:net';
import { brotliDecompressSync, gunzipSync, inflateSync } from 'node:zlib';
import type { API } from 'zca-js';
import type { ReplyTarget } from './types.js';

const ZERO_IV = Buffer.alloc(16, 0);
const DNS_CACHE_TTL_MS = 5 * 60 * 1000;
const WARMUP_INTERVAL_MS = 10_000;
const REQUEST_TIMEOUT_MS = 10_000;

interface DnsCacheEntry {
  address: string;
  family: number;
  expiresAt: number;
}

const dnsCache = new Map<string, DnsCacheEntry>();

function cachedIpv4Lookup(
  hostname: string,
  options: unknown,
  callback: (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void,
): void {
  const wantsAll = typeof options === 'object' && options !== null && (options as { all?: boolean }).all === true;
  const cached = dnsCache.get(hostname);
  if (cached && cached.expiresAt > Date.now()) {
    if (wantsAll) {
      callback(null, [{ address: cached.address, family: cached.family }]);
    } else {
      callback(null, cached.address, cached.family);
    }
    return;
  }

  dnsLookup(hostname, { family: 4 }, (err, address, family) => {
    if (!err && address) {
      dnsCache.set(hostname, { address, family, expiresAt: Date.now() + DNS_CACHE_TTL_MS });
      if (wantsAll) {
        callback(null, [{ address, family }]);
      } else {
        callback(null, address, family);
      }
      return;
    }
    // Fallback to OS default lookup (e.g. IPv6-only networks).
    dnsLookup(hostname, (err2, addr2, fam2) => {
      if (!err2 && addr2) {
        dnsCache.set(hostname, { address: addr2, family: fam2, expiresAt: Date.now() + DNS_CACHE_TTL_MS });
        if (wantsAll) callback(null, [{ address: addr2, family: fam2 }]);
        else callback(null, addr2, fam2);
        return;
      }
      callback(err2 ?? err, '');
    });
  });
}

function aesAlgorithmForKey(keyBuf: Buffer): 'aes-128-cbc' | 'aes-192-cbc' | 'aes-256-cbc' {
  if (keyBuf.length === 16) return 'aes-128-cbc';
  if (keyBuf.length === 24) return 'aes-192-cbc';
  if (keyBuf.length === 32) return 'aes-256-cbc';
  throw new Error(`Unsupported AES key length: ${keyBuf.length}`);
}

export function fastEncodeAes(keyBuf: Buffer, plaintext: string): string {
  const cipher = createCipheriv(aesAlgorithmForKey(keyBuf), keyBuf, ZERO_IV);
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]).toString('base64');
}

export function fastDecodeAes(keyBuf: Buffer, encryptedBase64: string): string {
  const raw = Buffer.from(decodeURIComponent(encryptedBase64), 'base64');
  const decipher = createDecipheriv(aesAlgorithmForKey(keyBuf), keyBuf, ZERO_IV);
  return Buffer.concat([decipher.update(raw), decipher.final()]).toString('utf8');
}

function clientMessageType(msgType: string): number {
  switch (msgType) {
    case 'webchat': return 1;
    case 'chat.voice': return 31;
    case 'chat.photo': return 32;
    case 'chat.sticker': return 36;
    case 'chat.doodle': return 37;
    case 'chat.recommended':
    case 'chat.link': return 38;
    case 'chat.location.new': return 43;
    case 'chat.video.msg': return 44;
    case 'share.file': return 46;
    case 'chat.gif': return 49;
    default: return 1;
  }
}

function decodeBody(raw: Buffer, encoding: string | undefined): string {
  if (!encoding || encoding === 'identity') return raw.toString('utf8');
  if (encoding === 'gzip') return gunzipSync(raw).toString('utf8');
  if (encoding === 'br') return brotliDecompressSync(raw).toString('utf8');
  if (encoding === 'deflate') return inflateSync(raw).toString('utf8');
  return raw.toString('utf8');
}

export interface FastSendResult {
  msgId: string;
  reusedSocket: boolean;
}

/**
 * Ultra-low-latency Zalo Group message sender:
 * - Native OpenSSL AES-NI encryption (replaces pure-JS crypto-js)
 * - In-RAM IPv4 DNS cache (0ms DNS)
 * - LIFO persistent HTTPS Keep-Alive agent + TCP_NODELAY
 * - Active 18s socket warm-up loop so TLS handshake is 0ms on incoming orders
 * - Pre-serialized Cookie & URL paths (0ms tough-cookie overhead)
 * - Uncompressed identity encoding for tiny JSON acknowledgements
 */
export class FastGroupSender {
  private readonly agent: HttpsAgent;
  private readonly hostname: string;
  private readonly port: number;
  private readonly origin: string;
  private readonly quotePath: string;
  private readonly sendMsgPath: string;
  private readonly keyBuf: Buffer;
  private readonly userAgent: string;
  private cookieHeader: string;
  private warmupTimer?: NodeJS.Timeout;
  private stopped = false;

  private constructor(
    private readonly api: API,
    hostname: string,
    port: number,
    origin: string,
    quotePath: string,
    sendMsgPath: string,
    keyBuf: Buffer,
    userAgent: string,
    cookieHeader: string,
  ) {
    this.hostname = hostname;
    this.port = port;
    this.origin = origin;
    this.quotePath = quotePath;
    this.sendMsgPath = sendMsgPath;
    this.keyBuf = keyBuf;
    this.userAgent = userAgent;
    this.cookieHeader = cookieHeader;
    this.agent = new HttpsAgent({
      keepAlive: true,
      keepAliveMsecs: 15_000,
      maxSockets: 8,
      maxFreeSockets: 4,
      scheduling: 'lifo',
      timeout: 90_000,
      lookup: cachedIpv4Lookup as never,
    });
  }

  static tryCreate(api: API): FastGroupSender | null {
    try {
      const ctx = api.getContext() as {
        secretKey?: string | null;
        cookie?: { getCookieStringSync?: (origin: string) => string };
        userAgent?: string;
        API_VERSION?: number;
        API_TYPE?: number;
      };
      const groupBase = (api as unknown as { zpwServiceMap?: { group?: string[] } }).zpwServiceMap?.group?.[0];
      if (!ctx?.secretKey || !ctx.userAgent || !ctx.cookie?.getCookieStringSync || !groupBase) {
        return null;
      }
      const keyBuf = Buffer.from(ctx.secretKey, 'base64');
      aesAlgorithmForKey(keyBuf); // Validate supported key size upfront.

      const parsed = new URL(groupBase);
      if (parsed.protocol !== 'https:') return null;

      const ver = String(ctx.API_VERSION ?? 649);
      const type = String(ctx.API_TYPE ?? 30);
      const basePath = parsed.pathname.replace(/\/$/, '');
      const query = `nretry=0&zpw_ver=${encodeURIComponent(ver)}&zpw_type=${encodeURIComponent(type)}`;
      const quotePath = `${basePath}/api/group/quote?${query}`;
      const sendMsgPath = `${basePath}/api/group/sendmsg?${query}`;
      const cookieHeader = ctx.cookie.getCookieStringSync(parsed.origin);
      if (!cookieHeader) return null;

      return new FastGroupSender(
        api,
        parsed.hostname,
        parsed.port ? Number(parsed.port) : 443,
        parsed.origin,
        quotePath,
        sendMsgPath,
        keyBuf,
        ctx.userAgent,
        cookieHeader,
      );
    } catch {
      return null;
    }
  }

  refreshCookieCache(): void {
    try {
      const ctx = this.api.getContext() as { cookie?: { getCookieStringSync?: (origin: string) => string } };
      const fresh = ctx?.cookie?.getCookieStringSync?.(this.origin);
      if (fresh) this.cookieHeader = fresh;
    } catch {
      // Keep existing cookie header on transient read errors.
    }
  }

  startWarmup(): void {
    if (this.stopped || this.warmupTimer) return;
    this.probeSocket();
    this.warmupTimer = setInterval(() => {
      if (!this.stopped) this.probeSocket();
    }, WARMUP_INTERVAL_MS);
    this.warmupTimer.unref();
  }

  private probeSocket(allowReplace = true): void {
    // Lightweight GET / keeps 1 TLS socket permanently hot in the LIFO pool.
    const req = httpsRequest(
      {
        agent: this.agent,
        hostname: this.hostname,
        port: this.port,
        path: '/',
        method: 'GET',
        headers: {
          Connection: 'keep-alive',
          'Accept-Encoding': 'identity',
          'User-Agent': this.userAgent,
        },
        timeout: 5_000,
      },
      (res) => {
        const closedByServer = res.headers.connection?.toLowerCase() === 'close';
        res.resume();
        res.on('end', () => {
          // If server rotated/closed the connection (e.g. keepalive_requests cap), immediately re-warm 1 fresh socket.
          if (closedByServer && allowReplace && !this.stopped) {
            setImmediate(() => {
              if (!this.stopped) this.probeSocket(false);
            });
          }
        });
      },
    );
    req.on('socket', (socket: Socket) => {
      socket.setNoDelay(true);
    });
    req.on('error', () => {
      // Best-effort warm-up only; ignore transient probe errors.
    });
    req.on('timeout', () => {
      req.destroy();
    });
    req.end();
  }

  stop(): void {
    this.stopped = true;
    clearInterval(this.warmupTimer);
    this.warmupTimer = undefined;
    this.agent.destroy();
  }

  sendGroupReply(target: ReplyTarget, text: string, quoteAndMention: boolean): Promise<FastSendResult> {
    const cleanText = text.trim();
    if (!cleanText) {
      return Promise.reject(new Error('Nội dung câu trả lời không được để trống.'));
    }

    const useQuote =
      quoteAndMention &&
      typeof target.quote?.content === 'string' &&
      Boolean(target.quote.msgId && target.quote.cliMsgId) &&
      target.quote.msgType !== 'group.poll';
    let params: Record<string, unknown>;
    let path: string;

    if (useQuote) {
      const tag = '@' + (target.senderName.replace(/[\r\n\t]/g, ' ').trim().slice(0, 150) || 'Thành viên');
      const message = `${tag} ${cleanText}`;
      const mentionInfo = JSON.stringify([{ pos: 0, uid: target.senderId, len: tag.length, type: 0 }]);
      params = {
        grid: target.threadId,
        message,
        clientId: Date.now(),
        mentionInfo,
        qmsgOwner: target.quote.uidFrom,
        qmsgId: target.quote.msgId,
        qmsgCliId: target.quote.cliMsgId,
        qmsgType: clientMessageType(target.quote.msgType),
        qmsgTs: target.quote.ts,
        qmsg: target.quote.content,
        visibility: 0,
        qmsgTTL: target.quote.ttl,
        ttl: 0,
      };
      if (target.quote.propertyExt !== undefined) {
        params.qmsgAttach = JSON.stringify(target.quote.propertyExt);
      }
      path = this.quotePath;
    } else {
      params = {
        message: cleanText,
        clientId: Date.now(),
        ttl: 0,
        visibility: 0,
        grid: target.threadId,
      };
      path = this.sendMsgPath;
    }

    const encrypted = fastEncodeAes(this.keyBuf, JSON.stringify(params));
    const body = Buffer.from(`params=${encodeURIComponent(encrypted)}`, 'utf8');

    return new Promise<FastSendResult>((resolve, reject) => {
      let settled = false;
      const done = (err: Error | null, value?: FastSendResult) => {
        if (settled) return;
        settled = true;
        if (err) reject(err);
        else resolve(value!);
      };

      const req = httpsRequest(
        {
          agent: this.agent,
          hostname: this.hostname,
          port: this.port,
          path,
          method: 'POST',
          headers: {
            Accept: 'application/json, text/plain, */*',
            'Accept-Encoding': 'identity',
            'Accept-Language': 'en-US,en;q=0.9',
            'Content-Type': 'application/x-www-form-urlencoded',
            'Content-Length': body.length,
            Connection: 'keep-alive',
            Cookie: this.cookieHeader,
            Origin: 'https://chat.zalo.me',
            Referer: 'https://chat.zalo.me/',
            'User-Agent': this.userAgent,
          },
          timeout: REQUEST_TIMEOUT_MS,
        },
        (res) => {
          const reusedSocket = req.reusedSocket;
          const closedByServer = res.headers.connection?.toLowerCase() === 'close';
          const chunks: Buffer[] = [];
          res.on('data', (chunk: Buffer) => chunks.push(chunk));
          res.on('end', () => {
            if (closedByServer && !this.stopped) {
              setImmediate(() => {
                if (!this.stopped) this.probeSocket(false);
              });
            }
            if (!res.statusCode || res.statusCode < 200 || res.statusCode >= 300) {
              done(new Error(`Zalo trả về mã HTTP ${res.statusCode ?? 0}.`));
              return;
            }
            try {
              const rawText = decodeBody(Buffer.concat(chunks), res.headers['content-encoding']);
              const outer = JSON.parse(rawText) as { error_code?: number | string; error_message?: string; data?: string };
              if (Number(outer.error_code) !== 0 || typeof outer.data !== 'string') {
                done(new Error(outer.error_message || 'Zalo từ chối gửi tin nhắn.'));
                return;
              }
              const inner = JSON.parse(fastDecodeAes(this.keyBuf, outer.data)) as {
                error_code?: number | string;
                error_message?: string;
                data?: { msgId?: string | number };
              };
              if (Number(inner.error_code) !== 0) {
                done(new Error(inner.error_message || 'Zalo không chấp nhận phản hồi.'));
                return;
              }
              const msgId = inner.data?.msgId;
              if (!msgId) {
                done(new Error('Zalo không xác nhận mã tin nhắn đã gửi.'));
                return;
              }
              done(null, { msgId: String(msgId), reusedSocket });
            } catch {
              done(new Error('Không đọc được phản hồi xác nhận từ Zalo.'));
            }
          });
          res.on('error', (err) => done(err));
        },
      );

      req.on('socket', (socket: Socket) => {
        socket.setNoDelay(true);
      });
      req.on('timeout', () => {
        req.destroy(new Error('Hết thời gian chờ phản hồi từ Zalo.'));
      });
      req.on('error', (err) => done(err));
      req.end(body);
    });
  }
}
