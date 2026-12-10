import { createCipheriv, createDecipheriv } from 'node:crypto';
import { lookup as dnsLookup, type LookupAddress } from 'node:dns';
import {
  connect as http2Connect,
  constants as http2Constants,
  type ClientHttp2Session,
  type OutgoingHttpHeaders,
} from 'node:http2';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { createConnection as netCreateConnection, isIP, type Socket } from 'node:net';
import { performance } from 'node:perf_hooks';
import { connect as tlsConnect, type ConnectionOptions as TlsConnectionOptions } from 'node:tls';
import { brotliDecompressSync, gunzipSync, inflateSync } from 'node:zlib';
import type { API } from 'zca-js';
import type { ReplyTarget } from './types.js';

const ZERO_IV = Buffer.alloc(16, 0);
const DNS_CACHE_TTL_MS = 5 * 60 * 1000;
const DNS_PROBE_TIMEOUT_MS = 1_500;
const MAX_PROBE_IPS = 5;
const H2_PING_INTERVAL_MS = 8_000;
const H2_PING_TIMEOUT_MS = 3_000;
const H1_WARMUP_INTERVAL_MS = 10_000;
const REQUEST_TIMEOUT_MS = 10_000;
const H2_RECONNECT_DELAYS_MS = [500, 1_500, 5_000, 15_000];

const SAFE_H2_RETRY_CODES = new Set([
  'ERR_HTTP2_INVALID_SESSION',
  'ERR_HTTP2_GOAWAY_SESSION',
  'ERR_HTTP2_SESSION_ERROR',
  'ERR_HTTP2_STREAM_CANCEL',
]);

interface DnsCacheEntry {
  addresses: string[];
  family: number;
  expiresAt: number;
  probing: boolean;
}

const dnsCache = new Map<string, DnsCacheEntry>();

export function clearDnsCache(): void {
  dnsCache.clear();
}

function probeSingleTcpRtt(ip: string, port: number): Promise<{ ip: string; rttMs: number } | null> {
  return new Promise((resolve) => {
    const t0 = performance.now();
    let settled = false;
    const finish = (value: { ip: string; rttMs: number } | null) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(value);
    };
    const socket = netCreateConnection({ host: ip, port });
    socket.setNoDelay(true);
    socket.setTimeout(DNS_PROBE_TIMEOUT_MS);
    socket.once('connect', () => finish({ ip, rttMs: performance.now() - t0 }));
    socket.once('timeout', () => finish(null));
    socket.once('error', () => finish(null));
  });
}

/**
 * Resolves all IPv4 A-records for a hostname and races lightweight TCP probes
 * in parallel so hot sockets always pin the lowest-RTT Zalo edge IP.
 */
export async function probeBestIpv4(hostname: string, port = 443): Promise<string | null> {
  if (isIP(hostname) !== 0 || hostname === 'localhost') {
    return hostname === 'localhost' ? '127.0.0.1' : hostname;
  }

  const existing = dnsCache.get(hostname);
  if (existing && existing.probing) {
    return existing.addresses[0] ?? null;
  }

  let addresses: string[] = [];
  try {
    const resolved = await new Promise<LookupAddress[]>((resolve, reject) => {
      dnsLookup(hostname, { family: 4, all: true }, (err, list) => {
        if (err) reject(err);
        else resolve(list);
      });
    });
    const unique = new Set<string>();
    for (const item of resolved) {
      if (item.address) unique.add(item.address);
    }
    addresses = [...unique];
  } catch {
    return existing?.addresses[0] ?? null;
  }

  if (addresses.length === 0) return existing?.addresses[0] ?? null;

  const entry: DnsCacheEntry = {
    addresses,
    family: 4,
    expiresAt: Date.now() + DNS_CACHE_TTL_MS,
    probing: addresses.length > 1,
  };
  dnsCache.set(hostname, entry);

  if (addresses.length === 1) {
    return addresses[0]!;
  }

  const candidates = addresses.slice(0, MAX_PROBE_IPS);
  try {
    const results = await Promise.all(candidates.map((ip) => probeSingleTcpRtt(ip, port)));
    const reachable = results
      .filter((r): r is { ip: string; rttMs: number } => r !== null)
      .sort((a, b) => a.rttMs - b.rttMs);
    if (reachable.length > 0) {
      const ranked = reachable.map((r) => r.ip);
      const rankedSet = new Set(ranked);
      for (const ip of addresses) {
        if (!rankedSet.has(ip)) ranked.push(ip);
      }
      entry.addresses = ranked;
      entry.expiresAt = Date.now() + DNS_CACHE_TTL_MS;
    }
  } finally {
    entry.probing = false;
  }

  return entry.addresses[0] ?? null;
}

export function getCachedBestIp(hostname: string): string | null {
  if (isIP(hostname) !== 0) return hostname;
  if (hostname === 'localhost') return '127.0.0.1';
  const entry = dnsCache.get(hostname);
  if (!entry || entry.expiresAt <= Date.now()) return null;
  return entry.addresses[0] ?? null;
}

function demoteIp(hostname: string, failedIp: string): void {
  const entry = dnsCache.get(hostname);
  if (!entry || entry.addresses.length <= 1) return;
  const idx = entry.addresses.indexOf(failedIp);
  if (idx === -1) return;
  entry.addresses.splice(idx, 1);
  entry.addresses.push(failedIp);
}

export function cachedIpv4Lookup(
  hostname: string,
  options: unknown,
  callback: (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void,
): void {
  const wantsAll = typeof options === 'object' && options !== null && (options as { all?: boolean }).all === true;
  if (isIP(hostname) !== 0) {
    const fam = isIP(hostname);
    if (wantsAll) callback(null, [{ address: hostname, family: fam }]);
    else callback(null, hostname, fam);
    return;
  }

  const cached = dnsCache.get(hostname);
  if (cached && cached.expiresAt > Date.now() && cached.addresses.length > 0) {
    const primary = cached.addresses[0]!;
    if (wantsAll) {
      callback(null, [{ address: primary, family: cached.family }]);
    } else {
      callback(null, primary, cached.family);
    }
    return;
  }

  dnsLookup(hostname, { family: 4, all: true }, (err, list) => {
    if (!err && Array.isArray(list) && list.length > 0) {
      const unique = [...new Set(list.map((i) => i.address).filter(Boolean))];
      if (unique.length > 0) {
        dnsCache.set(hostname, {
          addresses: unique,
          family: 4,
          expiresAt: Date.now() + DNS_CACHE_TTL_MS,
          probing: false,
        });
        const first = unique[0]!;
        if (wantsAll) callback(null, [{ address: first, family: 4 }]);
        else callback(null, first, 4);
        return;
      }
    }
    // Fallback to OS default lookup (e.g. IPv6-only networks).
    dnsLookup(hostname, (err2, addr2, fam2) => {
      if (!err2 && addr2) {
        dnsCache.set(hostname, {
          addresses: [addr2],
          family: fam2,
          expiresAt: Date.now() + DNS_CACHE_TTL_MS,
          probing: false,
        });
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
  protocol: 'h2' | 'h1';
}

export interface FastGroupSenderConfig {
  hostname: string;
  port: number;
  origin: string;
  quotePath: string;
  sendMsgPath: string;
  keyBuf: Buffer;
  userAgent: string;
  cookieHeader: string;
  refreshCookie?: () => string | undefined;
  tlsOptions?: Partial<TlsConnectionOptions>;
  enableHttp2?: boolean;
  h2PingIntervalMs?: number;
  h1WarmupIntervalMs?: number;
  requestTimeoutMs?: number;
}

/**
 * Ultra-low-latency Zalo Group message sender:
 * - Primary HTTP/2 (h2) over TLS 1.3 with HPACK header compression & 128-stream multiplexing
 * - Native 8-byte H2 PING keep-alive (zero collision with incoming orders) + zero-downtime GOAWAY handoff
 * - Multi-IP DNS RTT race to pin the fastest Zalo edge IP + TLS 1.3 Session Ticket resumption
 * - Native OpenSSL AES-NI encryption (replaces pure-JS crypto-js)
 * - Automatic fallback to dual-warm HTTP/1.1 LIFO Keep-Alive pool if H2 is unavailable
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
  private readonly refreshCookieFn?: () => string | undefined;
  private readonly tlsOptions?: Partial<TlsConnectionOptions>;
  private readonly h2PingIntervalMs: number;
  private readonly h1WarmupIntervalMs: number;
  private readonly requestTimeoutMs: number;

  private cookieHeader: string;
  private h2SendHeaders: OutgoingHttpHeaders;
  private h2QuoteHeaders: OutgoingHttpHeaders;

  private h2Session: ClientHttp2Session | null = null;
  private h2Ready = false;
  private h2Disabled = false;
  private h2ConnectFailures = 0;
  private h2ReconnectAttempt = 0;
  private cachedTlsSession?: Buffer;
  private lastPingRttMs: number | null = null;

  private h2PingTimer?: NodeJS.Timeout;
  private h2ReconnectTimer?: NodeJS.Timeout;
  private h1WarmupTimer?: NodeJS.Timeout;
  private dnsRefreshTimer?: NodeJS.Timeout;
  private stopped = false;

  private constructor(config: FastGroupSenderConfig) {
    this.hostname = config.hostname;
    this.port = config.port;
    this.origin = config.origin;
    this.quotePath = config.quotePath;
    this.sendMsgPath = config.sendMsgPath;
    this.keyBuf = config.keyBuf;
    this.userAgent = config.userAgent;
    this.cookieHeader = config.cookieHeader;
    this.refreshCookieFn = config.refreshCookie;
    this.tlsOptions = config.tlsOptions;
    this.h2Disabled = config.enableHttp2 === false;
    this.h2PingIntervalMs = config.h2PingIntervalMs ?? H2_PING_INTERVAL_MS;
    this.h1WarmupIntervalMs = config.h1WarmupIntervalMs ?? H1_WARMUP_INTERVAL_MS;
    this.requestTimeoutMs = config.requestTimeoutMs ?? REQUEST_TIMEOUT_MS;

    this.h2SendHeaders = this.buildH2Headers(this.sendMsgPath);
    this.h2QuoteHeaders = this.buildH2Headers(this.quotePath);

    this.agent = new HttpsAgent({
      keepAlive: true,
      keepAliveMsecs: 15_000,
      maxSockets: 8,
      maxFreeSockets: 4,
      scheduling: 'lifo',
      timeout: 90_000,
      lookup: cachedIpv4Lookup as never,
      ...(config.tlsOptions ?? {}),
    });
  }

  static createForConfig(config: FastGroupSenderConfig): FastGroupSender {
    aesAlgorithmForKey(config.keyBuf);
    return new FastGroupSender(config);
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

      return new FastGroupSender({
        hostname: parsed.hostname,
        port: parsed.port ? Number(parsed.port) : 443,
        origin: parsed.origin,
        quotePath,
        sendMsgPath,
        keyBuf,
        userAgent: ctx.userAgent,
        cookieHeader,
        refreshCookie: () => {
          const latestCtx = api.getContext() as { cookie?: { getCookieStringSync?: (origin: string) => string } };
          return latestCtx?.cookie?.getCookieStringSync?.(parsed.origin);
        },
      });
    } catch {
      return null;
    }
  }

  private buildH2Headers(path: string): OutgoingHttpHeaders {
    return {
      ':method': 'POST',
      ':path': path,
      accept: 'application/json, text/plain, */*',
      'accept-encoding': 'identity',
      'accept-language': 'en-US,en;q=0.9',
      'content-type': 'application/x-www-form-urlencoded',
      cookie: this.cookieHeader,
      origin: 'https://chat.zalo.me',
      referer: 'https://chat.zalo.me/',
      'user-agent': this.userAgent,
    };
  }

  getPingRttMs(): number | null {
    return this.lastPingRttMs;
  }

  isHttp2Ready(): boolean {
    return (
      !this.h2Disabled &&
      this.h2Ready &&
      this.h2Session !== null &&
      !this.h2Session.closed &&
      !this.h2Session.destroyed
    );
  }

  refreshCookieCache(): void {
    try {
      const fresh = this.refreshCookieFn?.();
      if (fresh && fresh !== this.cookieHeader) {
        this.cookieHeader = fresh;
        this.h2SendHeaders = this.buildH2Headers(this.sendMsgPath);
        this.h2QuoteHeaders = this.buildH2Headers(this.quotePath);
      }
    } catch {
      // Keep existing cookie header on transient read errors.
    }
  }

  startWarmup(): void {
    if (this.stopped) return;

    if (!this.dnsRefreshTimer) {
      void probeBestIpv4(this.hostname, this.port).then(() => {
        if (!this.stopped && !this.h2Disabled && !this.h2Session) {
          this.ensureH2Session();
        }
      });
      this.dnsRefreshTimer = setInterval(() => {
        if (!this.stopped) void probeBestIpv4(this.hostname, this.port);
      }, DNS_CACHE_TTL_MS);
      this.dnsRefreshTimer.unref();
    }

    if (!this.h2Disabled) {
      this.ensureH2Session();
    } else {
      this.startH1Warmup();
    }
  }

  private scheduleH2Reconnect(): void {
    if (this.stopped || this.h2Disabled || this.h2ReconnectTimer) return;
    const delayMs =
      H2_RECONNECT_DELAYS_MS[Math.min(this.h2ReconnectAttempt, H2_RECONNECT_DELAYS_MS.length - 1)]!;
    this.h2ReconnectAttempt++;
    this.h2ReconnectTimer = setTimeout(() => {
      this.h2ReconnectTimer = undefined;
      if (!this.stopped && !this.h2Disabled) {
        this.ensureH2Session();
      }
    }, delayMs);
    this.h2ReconnectTimer.unref();
  }

  private clearH2PingTimer(): void {
    if (this.h2PingTimer) {
      clearInterval(this.h2PingTimer);
      this.h2PingTimer = undefined;
    }
  }

  private ensureH2Session(): ClientHttp2Session | null {
    if (this.stopped || this.h2Disabled) return null;
    if (this.h2Session && !this.h2Session.closed && !this.h2Session.destroyed) {
      return this.h2Session;
    }
    if (this.h2ReconnectTimer) {
      clearTimeout(this.h2ReconnectTimer);
      this.h2ReconnectTimer = undefined;
    }

    const pinnedIp = getCachedBestIp(this.hostname);
    const targetHost = pinnedIp ?? this.hostname;
    const servername = isIP(this.hostname) === 0 ? this.hostname : undefined;
    let connectedOnce = false;

    const session = http2Connect(this.origin, {
      createConnection: () => {
        const socket = tlsConnect({
          ...(this.tlsOptions ?? {}),
          host: targetHost,
          port: this.port,
          ...(servername ? { servername } : {}),
          ALPNProtocols: ['h2'],
          ...(this.cachedTlsSession ? { session: this.cachedTlsSession } : {}),
          lookup: pinnedIp ? undefined : (cachedIpv4Lookup as never),
        });
        socket.setNoDelay(true);
        socket.on('session', (tlsSession) => {
          this.cachedTlsSession = tlsSession;
        });
        return socket;
      },
    });

    this.h2Session = session;
    this.h2Ready = false;

    session.once('connect', () => {
      if (this.stopped) {
        session.destroy();
        return;
      }
      connectedOnce = true;
      if (this.h2Session === session) {
        this.h2Ready = true;
        this.h2ConnectFailures = 0;
        this.h2ReconnectAttempt = 0;
        this.stopH1Warmup();
        this.startH2PingLoop(session);
      }
    });

    session.on('goaway', () => {
      // Zero-downtime rotation: detach immediately, warm a fresh H2 session, let old streams finish.
      if (this.h2Session === session) {
        this.h2Session = null;
        this.h2Ready = false;
        this.clearH2PingTimer();
        if (!this.stopped && !this.h2Disabled) {
          this.ensureH2Session();
        }
      }
      if (!session.closed && !session.destroyed) {
        session.close();
      }
    });

    session.on('error', () => {
      if (pinnedIp && !connectedOnce) {
        demoteIp(this.hostname, pinnedIp);
      }
      if (this.h2Session === session) {
        this.h2Session = null;
        this.h2Ready = false;
        this.clearH2PingTimer();
      }
    });

    session.on('close', () => {
      if (this.h2Session === session) {
        this.h2Session = null;
        this.h2Ready = false;
        this.clearH2PingTimer();
      }
      if (this.stopped) return;
      if (!connectedOnce) {
        this.h2ConnectFailures++;
        if (this.h2ConnectFailures >= 2) {
          // Server rejected or failed H2 repeatedly; fall back cleanly to warm HTTP/1.1 pool.
          this.h2Disabled = true;
          this.startH1Warmup();
          return;
        }
      }
      this.scheduleH2Reconnect();
    });

    return session;
  }

  private startH2PingLoop(session: ClientHttp2Session): void {
    this.clearH2PingTimer();
    const runPing = () => {
      if (this.stopped || this.h2Session !== session || session.closed || session.destroyed) {
        this.clearH2PingTimer();
        return;
      }
      let pingDone = false;
      const timeout = setTimeout(() => {
        if (pingDone) return;
        pingDone = true;
        if (this.h2Session === session) {
          this.h2Session = null;
          this.h2Ready = false;
          this.clearH2PingTimer();
          session.destroy();
          if (!this.stopped && !this.h2Disabled) {
            this.ensureH2Session();
          }
        }
      }, H2_PING_TIMEOUT_MS);
      timeout.unref();

      try {
        session.ping((err, duration) => {
          if (pingDone) return;
          pingDone = true;
          clearTimeout(timeout);
          if (err) {
            if (this.h2Session === session) {
              this.h2Session = null;
              this.h2Ready = false;
              this.clearH2PingTimer();
              session.destroy();
              if (!this.stopped && !this.h2Disabled) {
                this.ensureH2Session();
              }
            }
            return;
          }
          this.lastPingRttMs = duration;
        });
      } catch {
        clearTimeout(timeout);
      }
    };

    this.h2PingTimer = setInterval(runPing, this.h2PingIntervalMs);
    this.h2PingTimer.unref();
  }

  private startH1Warmup(): void {
    if (this.stopped || this.h1WarmupTimer) return;
    // Keep 2 hot sockets in H1 fallback mode so probeSocket never blocks a live order.
    this.probeH1Socket();
    this.probeH1Socket();
    this.h1WarmupTimer = setInterval(() => {
      if (!this.stopped) this.probeH1Socket();
    }, this.h1WarmupIntervalMs);
    this.h1WarmupTimer.unref();
  }

  private stopH1Warmup(): void {
    if (this.h1WarmupTimer) {
      clearInterval(this.h1WarmupTimer);
      this.h1WarmupTimer = undefined;
    }
  }

  private probeH1Socket(allowReplace = true): void {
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
          if (closedByServer && allowReplace && !this.stopped) {
            setImmediate(() => {
              if (!this.stopped) this.probeH1Socket(false);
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
    this.clearH2PingTimer();
    this.stopH1Warmup();
    if (this.h2ReconnectTimer) {
      clearTimeout(this.h2ReconnectTimer);
      this.h2ReconnectTimer = undefined;
    }
    if (this.dnsRefreshTimer) {
      clearInterval(this.dnsRefreshTimer);
      this.dnsRefreshTimer = undefined;
    }
    if (this.h2Session) {
      try {
        this.h2Session.destroy();
      } catch {
        // ignore teardown errors
      }
      this.h2Session = null;
      this.h2Ready = false;
    }
    this.agent.destroy();
  }

  private parseReplyPayload(
    statusCode: number | undefined,
    contentEncoding: string | undefined,
    rawBody: Buffer,
  ): string {
    if (!statusCode || statusCode < 200 || statusCode >= 300) {
      throw new Error(`Zalo trả về mã HTTP ${statusCode ?? 0}.`);
    }
    let outer: { error_code?: number | string; error_message?: string; data?: string };
    let inner: { error_code?: number | string; error_message?: string; data?: { msgId?: string | number } };
    try {
      const rawText = decodeBody(rawBody, contentEncoding);
      outer = JSON.parse(rawText) as { error_code?: number | string; error_message?: string; data?: string };
    } catch {
      throw new Error('Không đọc được phản hồi xác nhận từ Zalo.');
    }
    if (Number(outer.error_code) !== 0 || typeof outer.data !== 'string') {
      throw new Error(outer.error_message || 'Zalo từ chối gửi tin nhắn.');
    }
    try {
      inner = JSON.parse(fastDecodeAes(this.keyBuf, outer.data)) as {
        error_code?: number | string;
        error_message?: string;
        data?: { msgId?: string | number };
      };
    } catch {
      throw new Error('Không đọc được phản hồi xác nhận từ Zalo.');
    }
    if (Number(inner.error_code) !== 0) {
      throw new Error(inner.error_message || 'Zalo không chấp nhận phản hồi.');
    }
    const msgId = inner.data?.msgId;
    if (!msgId) {
      throw new Error('Zalo không xác nhận mã tin nhắn đã gửi.');
    }
    return String(msgId);
  }

  private sendViaH2(useQuote: boolean, body: Buffer): Promise<FastSendResult> {
    const wasReady = this.isHttp2Ready();
    const session = this.ensureH2Session();
    if (!session) {
      return Promise.reject(Object.assign(new Error('HTTP/2 session unavailable'), { safeToFallback: true }));
    }

    return new Promise<FastSendResult>((resolve, reject) => {
      let settled = false;
      let responseStarted = false;
      const done = (err: Error | null, value?: FastSendResult) => {
        if (settled) return;
        settled = true;
        if (err) reject(err);
        else resolve(value!);
      };

      let stream;
      try {
        const headers: OutgoingHttpHeaders = {
          ...(useQuote ? this.h2QuoteHeaders : this.h2SendHeaders),
          'content-length': body.length,
        };
        stream = session.request(headers, { endStream: false });
      } catch (err) {
        const wrapped = err instanceof Error ? err : new Error(String(err));
        (wrapped as Error & { safeToFallback?: boolean }).safeToFallback = true;
        done(wrapped);
        return;
      }

      let statusCode: number | undefined;
      let contentEncoding: string | undefined;
      const chunks: Buffer[] = [];

      stream.setTimeout(this.requestTimeoutMs, () => {
        stream.close(http2Constants.NGHTTP2_CANCEL);
        done(new Error('Hết thời gian chờ phản hồi từ Zalo.'));
      });

      stream.on('response', (headers) => {
        responseStarted = true;
        const rawStatus = headers[':status'];
        statusCode = typeof rawStatus === 'number' ? rawStatus : Number(rawStatus);
        const enc = headers['content-encoding'];
        contentEncoding = Array.isArray(enc) ? enc[0] : enc;
      });

      stream.on('data', (chunk: Buffer) => chunks.push(chunk));

      stream.on('end', () => {
        try {
          const msgId = this.parseReplyPayload(statusCode, contentEncoding, Buffer.concat(chunks));
          done(null, { msgId, reusedSocket: wasReady, protocol: 'h2' });
        } catch (err) {
          done(err instanceof Error ? err : new Error('Không đọc được phản hồi xác nhận từ Zalo.'));
        }
      });

      stream.on('close', () => {
        if (settled) return;
        if (stream.rstCode === http2Constants.NGHTTP2_REFUSED_STREAM && !responseStarted) {
          done(Object.assign(new Error('HTTP/2 stream refused before processing'), { safeToFallback: true }));
          return;
        }
        if (!responseStarted) {
          done(new Error('Kết nối HTTP/2 bị đóng trước khi Zalo xác nhận.'));
        }
      });

      stream.on('error', (err: NodeJS.ErrnoException) => {
        const code = err?.code || '';
        const isRefused = stream.rstCode === http2Constants.NGHTTP2_REFUSED_STREAM;
        const canFallback =
          !responseStarted &&
          (isRefused || SAFE_H2_RETRY_CODES.has(code) || (!wasReady && !this.h2Ready));
        if (canFallback) {
          (err as Error & { safeToFallback?: boolean }).safeToFallback = true;
        }
        done(err);
      });

      stream.end(body);
    });
  }

  private sendViaH1(path: string, body: Buffer): Promise<FastSendResult> {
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
          timeout: this.requestTimeoutMs,
        },
        (res) => {
          const reusedSocket = req.reusedSocket;
          const closedByServer = res.headers.connection?.toLowerCase() === 'close';
          const chunks: Buffer[] = [];
          res.on('data', (chunk: Buffer) => chunks.push(chunk));
          res.on('end', () => {
            if (closedByServer && this.h2Disabled && !this.stopped) {
              setImmediate(() => {
                if (!this.stopped) this.probeH1Socket(false);
              });
            }
            try {
              const enc = res.headers['content-encoding'];
              const msgId = this.parseReplyPayload(
                res.statusCode,
                Array.isArray(enc) ? enc[0] : enc,
                Buffer.concat(chunks),
              );
              done(null, { msgId, reusedSocket, protocol: 'h1' });
            } catch (err) {
              done(err instanceof Error ? err : new Error('Không đọc được phản hồi xác nhận từ Zalo.'));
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

  sendGroupReply(target: ReplyTarget, text: string, quote = true, mention = false): Promise<FastSendResult> {
    const cleanText = text.trim();
    if (!cleanText) {
      return Promise.reject(new Error('Nội dung câu trả lời không được để trống.'));
    }

    const useQuote =
      quote &&
      typeof target.quote?.content === 'string' &&
      Boolean(target.quote.msgId && target.quote.cliMsgId && target.quote.uidFrom) &&
      target.quote.msgType !== 'group.poll';
    let params: Record<string, unknown>;
    let path: string;

    if (useQuote) {
      let message = cleanText;
      let mentionInfo: string | undefined;
      if (mention) {
        const tag = '@' + (target.senderName.replace(/[\r\n\t]/g, ' ').trim().slice(0, 150) || 'Thành viên');
        message = `${tag} ${cleanText}`;
        mentionInfo = JSON.stringify([{ pos: 0, uid: target.senderId, len: tag.length, type: 0 }]);
      }
      params = {
        grid: target.threadId,
        message,
        clientId: Date.now(),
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
      if (mentionInfo !== undefined) {
        params.mentionInfo = mentionInfo;
      }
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

    if (!this.h2Disabled) {
      return this.sendViaH2(useQuote, body).catch((err: Error & { safeToFallback?: boolean }) => {
        if (err && err.safeToFallback) {
          return this.sendViaH1(path, body);
        }
        throw err;
      });
    }

    return this.sendViaH1(path, body);
  }
}
