import { createDecipheriv } from 'node:crypto';
import type { Socket } from 'node:net';
import { performance } from 'node:perf_hooks';
import { inflateRawSync, unzipSync } from 'node:zlib';
import WebSocket from 'ws';
import type { API, SendMessageQuote } from 'zca-js';
import { cachedIpv4Lookup, probeHostRtt } from './fast-transport.js';
import type { IncomingMessage, SessionEvents } from './types.js';

const DEFAULT_PING_INTERVAL_MS = 30_000;
const WS_HANDSHAKE_TIMEOUT_MS = 15_000;
const WS_PROBE_TIMEOUT_MS = 800;
const MAX_WS_PROBE_HOSTS = 5;
const UNSAFE_INT_RE = /(?:[:[,]\s*)-?\d{16,}/;

interface RawZaloGroupMsg {
  msgId?: string | number;
  cliMsgId?: string | number;
  uidFrom?: string | number;
  idTo?: string | number;
  dName?: string;
  content?: unknown;
  ts?: string | number;
  msgType?: string;
  ttl?: number;
  propertyExt?: SendMessageQuote['propertyExt'];
}

export interface FastWsEnvelope {
  data: string;
  encrypt: number;
}

export function gcmAlgorithmForKey(keyBuf: Buffer): 'aes-128-gcm' | 'aes-192-gcm' | 'aes-256-gcm' {
  if (keyBuf.length === 16) return 'aes-128-gcm';
  if (keyBuf.length === 24) return 'aes-192-gcm';
  if (keyBuf.length === 32) return 'aes-256-gcm';
  throw new Error(`Unsupported AES-GCM key length: ${keyBuf.length}`);
}

/**
 * Native V8 JSON.parse that stays on the pure C++ fast path whenever no unquoted
 * 16+ digit integer appears (99%+ of Zalo WS frames), and falls back to the ES2024
 * reviver `context.source` only when an unsafe 64-bit integer is present.
 */
export function safeParseZaloJson(raw: string): unknown {
  if (!UNSAFE_INT_RE.test(raw)) {
    return JSON.parse(raw);
  }
  return JSON.parse(raw, (_key, value, context?: { source?: string }) => {
    if (typeof value === 'number' && !Number.isSafeInteger(value) && context?.source) {
      return context.source;
    }
    return value;
  });
}

function decompressWsPayload(buf: Buffer): Buffer {
  try {
    // Auto-detects both GZIP (1f 8b, used by Zalo WS) and ZLIB (78 9c), matching pako.inflate().
    return unzipSync(buf);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'Z_DATA_ERROR') {
      return inflateRawSync(buf);
    }
    throw err;
  }
}

/**
 * Synchronous native C++ replacement for zca-js `decodeEventData()`:
 * - Zero libuv threadpool hops (replaces async WebCrypto `crypto.subtle`)
 * - Reuses pre-decoded cipherKey Buffer (zero per-frame key import)
 * - Native C `zlib.unzipSync` supporting both GZIP & ZLIB (replaces pure-JS `pako.inflate`)
 * - Native V8 `JSON.parse` with 64-bit ID preservation (replaces `json-bigint`)
 */
export function fastDecodeWsEvent(parsed: FastWsEnvelope, cipherKeyBuf: Buffer | null): unknown {
  if (typeof parsed.data !== 'string') {
    throw new Error(`Invalid WS data type: ${typeof parsed.data}`);
  }
  const encryptType = parsed.encrypt;
  if (typeof encryptType !== 'number' || encryptType < 0 || encryptType > 3) {
    throw new Error(`Invalid WS encrypt type: ${String(encryptType)}`);
  }
  if (encryptType === 0) {
    return safeParseZaloJson(parsed.data);
  }

  const b64 =
    encryptType === 1 || parsed.data.indexOf('%') === -1
      ? parsed.data
      : decodeURIComponent(parsed.data);
  const rawBuf = Buffer.from(b64, 'base64');
  let decryptedBuf: Buffer = rawBuf;

  if (encryptType !== 1) {
    if (!cipherKeyBuf || rawBuf.length < 48) {
      throw new Error('Invalid encrypted WS frame length or missing cipher key');
    }
    const iv = rawBuf.subarray(0, 16);
    const aad = rawBuf.subarray(16, 32);
    const tag = rawBuf.subarray(rawBuf.length - 16);
    const ciphertext = rawBuf.subarray(32, rawBuf.length - 16);
    const decipher = createDecipheriv(gcmAlgorithmForKey(cipherKeyBuf), cipherKeyBuf, iv, {
      authTagLength: 16,
    });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    decryptedBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  }

  const jsonBuf = encryptType === 3 ? decryptedBuf : decompressWsPayload(decryptedBuf);
  const text = jsonBuf.toString('utf8');
  if (!text) return null;
  return safeParseZaloJson(text);
}

export function buildWsPingFrame(eventId: number = Date.now()): Buffer {
  const payload = Buffer.from(`{"eventId":${eventId}}`, 'utf8');
  const frame = Buffer.allocUnsafe(4 + payload.length);
  frame.writeUInt8(1, 0);
  frame.writeUInt16LE(2, 1);
  frame.writeUInt8(1, 3);
  payload.copy(frame, 4);
  return frame;
}

export function parseWsHeader(buffer: Buffer): [number, number, number] {
  if (buffer.byteLength < 4) {
    throw new Error('Invalid WS frame header');
  }
  return [buffer[0]!, buffer.readUInt16LE(1), buffer[3]!];
}

function buildWsUrl(baseUrl: string, apiVersion: number, apiType: number): string {
  const url = new URL(baseUrl);
  url.searchParams.append('t', String(Date.now()));
  if (!url.searchParams.has('zpw_ver')) url.searchParams.set('zpw_ver', String(apiVersion));
  if (!url.searchParams.has('zpw_type')) url.searchParams.set('zpw_type', String(apiType));
  return url.toString();
}

interface WsMessageTiming {
  wsArrivedAt: number;
  receivedAt: number;
  decodeMs: number;
  wsEndpoint?: string;
}

function mapRawGroupMessage(
  msg: RawZaloGroupMsg,
  timing: WsMessageTiming,
): Omit<IncomingMessage, 'ownerId' | 'botId' | 'botAccountId'> {
  const numericTs = Number(msg.ts);
  const timestamp = Number.isFinite(numericTs)
    ? numericTs > 1e12
      ? numericTs
      : numericTs * 1000
    : timing.receivedAt;
  const uidFrom = String(msg.uidFrom ?? '');
  const msgId = String(msg.msgId ?? '');
  const cliMsgId = String(msg.cliMsgId ?? '');
  const ts = String(msg.ts ?? '');
  const msgType = typeof msg.msgType === 'string' ? msg.msgType : 'webchat';
  const ttl = typeof msg.ttl === 'number' ? msg.ttl : 0;

  return {
    msgId,
    cliMsgId,
    threadId: String(msg.idTo ?? ''),
    isGroup: true,
    isSelf: false,
    senderId: uidFrom,
    senderName: (typeof msg.dName === 'string' && msg.dName) || 'Thành viên',
    content: msg.content,
    timestamp,
    wsArrivedAt: timing.wsArrivedAt,
    wsEndpoint: timing.wsEndpoint,
    wsLagMs: Number.isFinite(numericTs) ? timing.receivedAt - timestamp : null,
    decodeMs: timing.decodeMs,
    quote: {
      content: msg.content as SendMessageQuote['content'],
      msgType,
      propertyExt: msg.propertyExt,
      uidFrom,
      msgId,
      cliMsgId,
      ts,
      ttl,
    },
  };
}

export interface FastZaloListenerConfig {
  wsUrls: string[];
  cookie: string;
  userAgent: string;
  apiVersion: number;
  apiType: number;
  pingIntervalMs: number;
  skipProbe?: boolean;
  probeTimeoutMs?: number;
}

/**
 * Ultra-low-latency Zalo WebSocket listener:
 * - Races TCP RTT probes across all Zalo WS endpoints/IPs to pin the lowest-latency ingress node
 * - Enables TCP_NODELAY + TCP keep-alive directly on the underlying WebSocket socket
 * - Drops 100% of non-group-message frames (seen/delivered/typing/reactions/controls/DMs)
 *   in <1µs right after inspecting the 4-byte binary header.
 * - Disables redundant WS-level permessage-deflate (Zalo payloads are already gzip-compressed inside AES-GCM).
 * - Decodes cmd=521 group messages synchronously in native C++ (AES-GCM + zlib + V8 JSON.parse fast-path)
 *   and dispatches directly into the message hot path on the same CPU tick.
 */
export class FastZaloListener {
  private ws: WebSocket | null = null;
  private cipherKeyBuf: Buffer | null = null;
  private pingTimer?: NodeJS.Timeout;
  private events: SessionEvents | null = null;
  private wsUrls: string[];
  private urlIndex = 0;
  private useDeflateFallback = false;
  private openedOnce = false;
  private probed = false;
  private starting = false;
  private startGen = 0;

  constructor(private readonly config: FastZaloListenerConfig) {
    this.wsUrls = [...config.wsUrls];
  }

  getOrderedWsUrls(): string[] {
    return [...this.wsUrls];
  }

  static tryCreate(api: API): FastZaloListener | null {
    try {
      const ctx = api.getContext() as {
        cookie?: { getCookieStringSync?: (origin: string) => string };
        userAgent?: string;
        API_VERSION?: number;
        API_TYPE?: number;
        loginInfo?: { zpw_ws?: string[] };
        settings?: { features?: { socket?: { ping_interval?: number } } };
      };
      const listenerUrls = (api.listener as unknown as { urls?: string[] })?.urls;
      const wsUrls = Array.isArray(ctx?.loginInfo?.zpw_ws) && ctx.loginInfo.zpw_ws.length > 0
        ? ctx.loginInfo.zpw_ws
        : Array.isArray(listenerUrls) && listenerUrls.length > 0
          ? listenerUrls
          : null;
      if (!wsUrls || !ctx?.userAgent || !ctx.cookie?.getCookieStringSync) {
        return null;
      }
      const cookie = ctx.cookie.getCookieStringSync('https://chat.zalo.me');
      if (!cookie) return null;

      const rawPing = ctx.settings?.features?.socket?.ping_interval;
      const pingIntervalMs =
        typeof rawPing === 'number' && Number.isFinite(rawPing) && rawPing >= 5_000
          ? rawPing
          : DEFAULT_PING_INTERVAL_MS;

      return new FastZaloListener({
        wsUrls,
        cookie,
        userAgent: ctx.userAgent,
        apiVersion: ctx.API_VERSION ?? 649,
        apiType: ctx.API_TYPE ?? 30,
        pingIntervalMs,
      });
    } catch {
      return null;
    }
  }

  on(events: SessionEvents): void {
    this.events = events;
  }

  private async probeAndRankWsUrls(): Promise<void> {
    if (this.wsUrls.length === 0) return;

    const hostMap = new Map<string, { hostname: string; port: number }>();
    for (const rawUrl of this.wsUrls) {
      try {
        const parsed = new URL(rawUrl);
        const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'ws:' ? 80 : 443;
        const key = `${parsed.hostname}:${port}`;
        if (!hostMap.has(key) && hostMap.size < MAX_WS_PROBE_HOSTS) {
          hostMap.set(key, { hostname: parsed.hostname, port });
        }
      } catch {
        // Ignore malformed URL entries.
      }
    }

    if (hostMap.size === 0) return;
    if (hostMap.size === 1) {
      const only = hostMap.values().next().value!;
      if (only.hostname === '127.0.0.1' || only.hostname === 'localhost') return;
    }

    const timeoutMs = this.config.probeTimeoutMs ?? WS_PROBE_TIMEOUT_MS;
    const entries = [...hostMap.entries()];
    const results = await Promise.all(
      entries.map(async ([key, target]) => {
        const probed = await probeHostRtt(target.hostname, target.port, timeoutMs);
        return [key, probed?.rttMs ?? Infinity] as const;
      }),
    );

    const rttByKey = new Map<string, number>(results);
    const ranked = this.wsUrls
      .map((url, idx) => {
        let rtt = Infinity;
        try {
          const parsed = new URL(url);
          const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'ws:' ? 80 : 443;
          rtt = rttByKey.get(`${parsed.hostname}:${port}`) ?? Infinity;
        } catch {
          // Keep Infinity for invalid URLs.
        }
        return { url, idx, rtt };
      })
      .sort((a, b) => (a.rtt !== b.rtt ? a.rtt - b.rtt : a.idx - b.idx));

    this.wsUrls = ranked.map((item) => item.url);
    this.urlIndex = 0;
  }

  start(): void {
    if (this.ws || this.starting) return;
    this.starting = true;
    const gen = ++this.startGen;

    if (!this.probed && !this.config.skipProbe) {
      this.probed = true;
      void this.probeAndRankWsUrls()
        .catch(() => undefined)
        .finally(() => {
          if (this.startGen !== gen || !this.starting) return;
          this.openSocket(gen);
        });
      return;
    }

    this.openSocket(gen);
  }

  private openSocket(gen: number): void {
    if (this.startGen !== gen || !this.starting || this.ws) return;
    const baseUrl = this.wsUrls[this.urlIndex % this.wsUrls.length]!;
    const wsUrl = buildWsUrl(baseUrl, this.config.apiVersion, this.config.apiType);
    const parsedHost = new URL(wsUrl).host;
    let wsEndpoint = parsedHost;
    let openedThisSocket = false;

    const ws = new WebSocket(wsUrl, {
      perMessageDeflate: this.useDeflateFallback,
      skipUTF8Validation: true,
      allowSynchronousEvents: true,
      handshakeTimeout: WS_HANDSHAKE_TIMEOUT_MS,
      lookup: cachedIpv4Lookup as never,
      headers: {
        'accept-language': 'en-US,en;q=0.9',
        'cache-control': 'no-cache',
        host: parsedHost,
        origin: 'https://chat.zalo.me',
        pragma: 'no-cache',
        'user-agent': this.config.userAgent,
        cookie: this.config.cookie,
      },
    });
    this.ws = ws;
    this.starting = false;

    ws.on('open', () => {
      if (this.ws !== ws) return;
      openedThisSocket = true;
      this.openedOnce = true;
      const rawSocket = (ws as unknown as { _socket?: Socket })._socket;
      if (rawSocket?.remoteAddress && rawSocket.remoteAddress !== parsedHost) {
        wsEndpoint = `${parsedHost} (${rawSocket.remoteAddress})`;
      }
      if (rawSocket && typeof rawSocket.setNoDelay === 'function') {
        rawSocket.setNoDelay(true);
        rawSocket.setKeepAlive?.(true, 10_000);
      }
      this.events?.connected();
    });

    ws.on('message', (raw: WebSocket.RawData) => {
      if (this.ws !== ws) return;
      const buf = Buffer.isBuffer(raw)
        ? raw
        : Array.isArray(raw)
          ? Buffer.concat(raw)
          : Buffer.from(raw);
      this.processFrame(buf, ws, wsEndpoint);
    });

    ws.on('close', (code: number) => {
      if (this.ws !== ws) return;
      this.reset();
      if (!openedThisSocket && !this.openedOnce && !this.useDeflateFallback) {
        // Fallback safety: if endpoint requires permessage-deflate negotiation, enable on retry.
        this.useDeflateFallback = true;
      }
      if (!openedThisSocket && this.wsUrls.length > 1) {
        this.urlIndex = (this.urlIndex + 1) % this.wsUrls.length;
      }
      this.events?.closed(code);
    });

    ws.on('error', (err: Error) => {
      if (this.ws !== ws) return;
      this.events?.error(err);
    });
  }

  /**
   * Processes a single raw Zalo WS binary frame synchronously.
   * Exposed for deterministic unit testing of header filtering, decryption, and dispatch.
   */
  processFrame(data: Buffer, activeWs?: WebSocket, wsEndpoint?: string): void {
    const wsArrivedAt = performance.now();
    if (data.byteLength < 4) return;

    const version = data[0]!;
    const cmd = data.readUInt16LE(1);
    const subCmd = data[3]!;

    // 1. HOT PATH: Group incoming messages (cmd=521, subCmd=0).
    if (version === 1 && cmd === 521 && subCmd === 0) {
      if (data.byteLength <= 4) return;
      const receivedAt = Date.now();
      try {
        const outer = JSON.parse(data.toString('utf8', 4)) as Partial<FastWsEnvelope>;
        if (typeof outer.data !== 'string' || typeof outer.encrypt !== 'number') return;
        const decoded = fastDecodeWsEvent(outer as FastWsEnvelope, this.cipherKeyBuf) as {
          data?: { groupMsgs?: RawZaloGroupMsg[] };
        } | null;
        const groupMsgs = decoded?.data?.groupMsgs;
        if (!Array.isArray(groupMsgs) || groupMsgs.length === 0) return;
        const decodeMs = Number((performance.now() - wsArrivedAt).toFixed(3));
        const emitMessage = this.events?.message;
        if (!emitMessage) return;
        const timing = { wsArrivedAt, receivedAt, decodeMs, wsEndpoint };

        for (let i = 0; i < groupMsgs.length; i++) {
          const msg = groupMsgs[i]!;
          if (typeof msg.content === 'object' && msg.content !== null && 'deleteMsg' in msg.content) {
            continue;
          }
          if (String(msg.uidFrom) === '0') {
            continue;
          }
          emitMessage(mapRawGroupMessage(msg, timing));
        }
      } catch (err) {
        this.events?.error(err);
      }
      return;
    }

    // 2. Cipher key handshake (cmd=1, subCmd=1).
    if (version === 1 && cmd === 1 && subCmd === 1) {
      if (data.byteLength <= 4) return;
      try {
        const parsed = JSON.parse(data.toString('utf8', 4)) as { key?: string };
        if (typeof parsed.key === 'string' && parsed.key.length > 0) {
          const keyBuf = Buffer.from(parsed.key, 'base64');
          gcmAlgorithmForKey(keyBuf); // Validate AES-GCM key size upfront.
          this.cipherKeyBuf = keyBuf;
          this.startPingLoop(activeWs ?? this.ws ?? undefined);
        }
      } catch (err) {
        this.events?.error(err);
      }
      return;
    }

    // 3. Duplicate login kick (cmd=3000, subCmd=0).
    if (version === 1 && cmd === 3000 && subCmd === 0) {
      const target = activeWs ?? this.ws;
      if (target && target.readyState !== WebSocket.CLOSED) {
        target.close(3000);
      } else if (!target) {
        this.events?.closed(3000);
      }
      return;
    }

    // 4. Drop ALL noise frames (522 delivered/seen, 602 typing, 612 reactions, 601 controls, 501 DMs, etc.).
  }

  private startPingLoop(ws?: WebSocket): void {
    if (this.pingTimer) clearInterval(this.pingTimer);
    if (!ws) return;
    this.pingTimer = setInterval(() => {
      if (this.ws !== ws || ws.readyState !== WebSocket.OPEN) {
        if (this.pingTimer) {
          clearInterval(this.pingTimer);
          this.pingTimer = undefined;
        }
        return;
      }
      try {
        ws.send(buildWsPingFrame(Date.now()));
      } catch {
        // Socket error/close handler will handle reconnection.
      }
    }, this.config.pingIntervalMs);
    this.pingTimer.unref();
  }

  stop(): void {
    this.startGen++;
    this.starting = false;
    const ws = this.ws;
    this.reset();
    if (ws) {
      try {
        ws.close(1000);
      } catch {
        // Ignore teardown errors on already-closed sockets.
      }
    }
  }

  private reset(): void {
    this.ws = null;
    this.cipherKeyBuf = null;
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = undefined;
    }
  }
}
