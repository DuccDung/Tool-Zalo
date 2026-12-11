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
import { canQuoteReply, ReplyFailure, type ReplyAttempt, type ReplyTarget } from './types.js';

const ZERO_IV = Buffer.alloc(16, 0);
const DNS_CACHE_TTL_MS = 5 * 60 * 1000;
const DNS_PROBE_TIMEOUT_MS = 1_500;
const MAX_PROBE_IPS = 5;
const H2_PING_INTERVAL_MS = 8_000;
const H2_PING_TIMEOUT_MS = 2_500;
const H1_WARMUP_INTERVAL_MS = 10_000;
const REQUEST_TIMEOUT_MS = 10_000;
const H2_RECONNECT_DELAYS_MS = [0, 500, 1_500, 5_000, 15_000];
const H2_COLD_RETRY_DELAYS_MS = [500, 1_500, 5_000, 15_000];

const H2_RECONNECT_READY_MS = 50;
const H2_SETUP_TIMEOUT_MS = 5_000;
const H2_RESPONSE_MAX_AGE_MS = 60_000;
const H2_ROUTE_SWITCH_MARGIN_MS = 2;
const H1_FALLBACK_WARMUP_DELAY_MS = 150;

interface DnsCacheEntry {
  addresses: string[];
  family: number;
  expiresAt: number;
  probing: boolean;
}

export interface HostProbeResult {
  hostname: string;
  ip: string;
  rttMs: number;
}

const dnsCache = new Map<string, DnsCacheEntry>();

export function clearDnsCache(): void {
  dnsCache.clear();
}

function subnet24(ip: string): string | null {
  if (isIP(ip) !== 4) return null;
  const lastDot = ip.lastIndexOf('.');
  return lastDot > 0 ? ip.slice(0, lastDot) : null;
}

/**
 * Picks up to `maxCount` distinct IPs from an RTT-ranked list, preferring
 * different /24 clusters so one congested Zalo edge PoP cannot stall replies.
 */
export function selectDiverseIps(addresses: readonly string[], maxCount = 2): string[] {
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const ip of addresses) {
    if (!ip || seen.has(ip)) continue;
    seen.add(ip);
    unique.push(ip);
  }
  if (unique.length <= 1 || maxCount <= 1) return unique.slice(0, maxCount);

  const picked: string[] = [unique[0]!];
  const pickedSubnets = new Set<string>();
  const firstSub = subnet24(unique[0]!);
  if (firstSub) pickedSubnets.add(firstSub);

  // First pass: prefer distinct /24 subnets.
  for (let i = 1; i < unique.length && picked.length < maxCount; i++) {
    const ip = unique[i]!;
    const sub = subnet24(ip);
    if (sub && !pickedSubnets.has(sub)) {
      picked.push(ip);
      pickedSubnets.add(sub);
    }
  }
  // Second pass: fill remaining slots with next fastest distinct IPs.
  for (let i = 1; i < unique.length && picked.length < maxCount; i++) {
    const ip = unique[i]!;
    if (!picked.includes(ip)) {
      picked.push(ip);
    }
  }
  return picked;
}

function probeSingleTcpRtt(
  ip: string,
  port: number,
  timeoutMs = DNS_PROBE_TIMEOUT_MS,
): Promise<{ ip: string; rttMs: number } | null> {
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
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish({ ip, rttMs: performance.now() - t0 }));
    socket.once('timeout', () => finish(null));
    socket.once('error', () => finish(null));
  });
}

/**
 * Resolves all IPv4 A-records for a hostname and races lightweight TCP probes
 * in parallel, returning the fastest reachable IP and its measured TCP RTT.
 */
export async function probeHostRtt(
  hostname: string,
  port = 443,
  timeoutMs = DNS_PROBE_TIMEOUT_MS,
): Promise<HostProbeResult | null> {
  if (isIP(hostname) !== 0 || hostname === 'localhost') {
    const ip = hostname === 'localhost' ? '127.0.0.1' : hostname;
    const res = await probeSingleTcpRtt(ip, port, timeoutMs);
    return res ? { hostname, ip: res.ip, rttMs: res.rttMs } : null;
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
    return null;
  }

  if (addresses.length === 0) return null;

  const entry: DnsCacheEntry = {
    addresses,
    family: 4,
    expiresAt: Date.now() + DNS_CACHE_TTL_MS,
    probing: true,
  };
  dnsCache.set(hostname, entry);

  const candidates = addresses.slice(0, MAX_PROBE_IPS);
  try {
    const results = await Promise.all(candidates.map((ip) => probeSingleTcpRtt(ip, port, timeoutMs)));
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
      return { hostname, ip: reachable[0]!.ip, rttMs: reachable[0]!.rttMs };
    }
  } finally {
    entry.probing = false;
  }

  return null;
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

  const probed = await probeHostRtt(hostname, port, DNS_PROBE_TIMEOUT_MS);
  if (probed) return probed.ip;
  return dnsCache.get(hostname)?.addresses[0] ?? existing?.addresses[0] ?? null;
}

export function getCachedBestIp(hostname: string): string | null {
  if (isIP(hostname) !== 0) return hostname;
  if (hostname === 'localhost') return '127.0.0.1';
  const entry = dnsCache.get(hostname);
  if (!entry || entry.expiresAt <= Date.now()) return null;
  return entry.addresses[0] ?? null;
}

export function getRankedCachedIps(hostname: string): string[] {
  if (isIP(hostname) !== 0) return [hostname];
  if (hostname === 'localhost') return ['127.0.0.1'];
  const entry = dnsCache.get(hostname);
  if (!entry || entry.expiresAt <= Date.now()) return [];
  return [...entry.addresses];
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

/**
 * Zero-regex, single-allocation encoder for `params=<encodeURIComponent(base64)>`.
 * Base64 only contains [A-Za-z0-9+/=], where only '+', '/', '=' require escaping.
 */
export function encodeBase64FormParam(base64: string): Buffer {
  const len = base64.length;
  let extra = 0;
  for (let i = 0; i < len; i++) {
    const c = base64.charCodeAt(i);
    if (c === 43 || c === 47 || c === 61) extra += 2; // '+', '/', '='
  }
  const out = Buffer.allocUnsafe(7 + len + extra);
  out[0] = 112; // p
  out[1] = 97; // a
  out[2] = 114; // r
  out[3] = 97; // a
  out[4] = 109; // m
  out[5] = 115; // s
  out[6] = 61; // =
  let pos = 7;
  for (let i = 0; i < len; i++) {
    const c = base64.charCodeAt(i);
    if (c === 43) {
      out[pos++] = 37;
      out[pos++] = 50;
      out[pos++] = 66;
    } else if (c === 47) {
      out[pos++] = 37;
      out[pos++] = 50;
      out[pos++] = 70;
    } else if (c === 61) {
      out[pos++] = 37;
      out[pos++] = 51;
      out[pos++] = 68;
    } else {
      out[pos++] = c;
    }
  }
  return out;
}

export interface FastSendResult {
  msgId: string;
  reusedSocket: boolean;
  protocol: 'h2' | 'h1';
  edgeIp?: string;
  pingRttMs?: number | null;
  attempts?: ReplyAttempt[];
  prepareMs?: number;
}

export interface EdgeEndpoint {
  host: string;
  port: number;
  label?: string;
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
  edgeEndpoints?: EdgeEndpoint[];
  h2PingIntervalMs?: number;
  h1WarmupIntervalMs?: number;
  requestTimeoutMs?: number;
}

interface H2Slot {
  index: number;
  targetHost: string;
  targetPort: number;
  origin: string;
  edgeLabel: string;
  pinnedIp: string | null;
  session: ClientHttp2Session | null;
  ready: boolean;
  reconnectAttempt: number;
  cachedTlsSession?: Buffer;
  lastPingRttMs: number | null;
  emaPingMs: number | null;
  responseLatency: H2ResponseLatency | null;
  inFlight: number;
  readyTimer?: NodeJS.Timeout;
  pingTimer?: NodeJS.Timeout;
  pingInitTimer?: NodeJS.Timeout;
  reconnectTimer?: NodeJS.Timeout;
  reconnectImmediate?: NodeJS.Immediate;
}

interface H2ResponseLatency {
  averageMs: number;
  sampledAt: number;
  count: number;
}

/**
 * Ultra-low-latency Zalo Group message sender:
 * - Dual-cluster HTTP/2 (h2) pool over TLS 1.3 spanning 2 distinct /24 Zalo edge subnets
 * - Staggered 8-byte H2 PING RTT tracking + adaptive slot routing + 0ms idle reconnect & GOAWAY handoff
 * - Single-pass OpenSSL AES-NI encryption + zero-regex Base64 form encoding
 * - Safe pre-execution failover (H2 Slot A -> H2 Slot B -> warm HTTP/1.1 LIFO pool), never duplicating after send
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
  private readonly customEndpoints?: EdgeEndpoint[];
  private readonly h2PingIntervalMs: number;
  private readonly h1WarmupIntervalMs: number;
  private readonly requestTimeoutMs: number;

  private cookieHeader: string;
  private h2SendHeaders: OutgoingHttpHeaders;
  private h2QuoteHeaders: OutgoingHttpHeaders;

  private readonly slots: H2Slot[] = [];
  private preferredH2Slot?: H2Slot;
  private nextH2TrialAt = 0;
  private readonly h2Sessions = new Set<ClientHttp2Session>();
  private readonly lastGoawayStream = new WeakMap<ClientHttp2Session, number>();
  private readonly h2Disabled: boolean;
  private h1WarmupTimer?: NodeJS.Timeout;
  private h1WarmupDelay?: NodeJS.Timeout;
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
    this.customEndpoints = config.edgeEndpoints?.slice(0, 2);
    this.h2Disabled = config.enableHttp2 === false;
    this.h2PingIntervalMs = config.h2PingIntervalMs ?? H2_PING_INTERVAL_MS;
    this.h1WarmupIntervalMs = config.h1WarmupIntervalMs ?? H1_WARMUP_INTERVAL_MS;
    this.requestTimeoutMs = config.requestTimeoutMs ?? REQUEST_TIMEOUT_MS;

    this.h2SendHeaders = this.buildH2Headers(this.sendMsgPath);
    this.h2QuoteHeaders = this.buildH2Headers(this.quotePath);

    if (this.customEndpoints && this.customEndpoints.length > 0) {
      for (let i = 0; i < this.customEndpoints.length; i++) {
        const ep = this.customEndpoints[i]!;
        this.slots.push(
          this.createSlot(
            i,
            ep.host,
            ep.port,
            `https://${ep.host}:${ep.port}`,
            isIP(ep.host) !== 0 ? ep.host : null,
            ep.label ?? `${ep.host}:${ep.port}`,
          ),
        );
      }
    } else {
      const initialIp = getCachedBestIp(this.hostname);
      this.slots.push(
        this.createSlot(
          0,
          initialIp ?? this.hostname,
          this.port,
          this.origin,
          initialIp,
          initialIp ?? this.hostname,
        ),
      );
    }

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

  private createSlot(
    index: number,
    targetHost: string,
    targetPort: number,
    origin: string,
    pinnedIp: string | null,
    edgeLabel: string,
  ): H2Slot {
    return {
      index,
      targetHost,
      targetPort,
      origin,
      edgeLabel,
      pinnedIp,
      session: null,
      ready: false,
      reconnectAttempt: 0,
      lastPingRttMs: null,
      emaPingMs: null,
      responseLatency: null,
      inFlight: 0,
    };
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

  private isSlotReady(slot: H2Slot): boolean {
    return (
      !this.h2Disabled &&
      slot.ready &&
      slot.session !== null &&
      !slot.session.closed &&
      !slot.session.destroyed
    );
  }

  getPingRttMs(): number | null {
    let best: number | null = null;
    for (const slot of this.slots) {
      if (slot.lastPingRttMs !== null && (best === null || slot.lastPingRttMs < best)) {
        best = slot.lastPingRttMs;
      }
    }
    return best;
  }

  getReadySlotCount(): number {
    if (this.h2Disabled) return 0;
    let count = 0;
    for (const slot of this.slots) {
      if (this.isSlotReady(slot)) count++;
    }
    return count;
  }

  getActiveEdgeIps(): string[] {
    return this.slots.filter((s) => this.isSlotReady(s)).map((s) => s.edgeLabel);
  }

  isHttp2Ready(): boolean {
    return this.getReadySlotCount() > 0;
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

  private syncDualSlotsFromDns(): void {
    if (this.stopped || this.h2Disabled || this.customEndpoints) return;
    const ranked = getRankedCachedIps(this.hostname);
    if (ranked.length === 0) return;

    const desired = selectDiverseIps(ranked, 2);
    const slot0 = this.slots[0]!;

    // Keep an already-live slot 0 undisturbed; assign slot 1 to a different /24 cluster IP.
    if (!slot0.pinnedIp && desired[0]) {
      slot0.pinnedIp = desired[0];
      slot0.targetHost = desired[0];
      slot0.edgeLabel = desired[0];
    }

    if (desired.length >= 2) {
      const secondIp = desired.find((ip) => ip !== slot0.pinnedIp) ?? desired[1]!;
      if (this.slots.length < 2) {
        const slot1 = this.createSlot(1, secondIp, this.port, this.origin, secondIp, secondIp);
        this.slots.push(slot1);
        this.ensureSlotSession(slot1);
      } else {
        const slot1 = this.slots[1]!;
        if (!this.isSlotReady(slot1) && slot1.pinnedIp !== secondIp) {
          slot1.pinnedIp = secondIp;
          slot1.targetHost = secondIp;
          slot1.edgeLabel = secondIp;
          this.ensureSlotSession(slot1);
        }
      }
    }
  }

  startWarmup(): void {
    if (this.stopped) return;

    if (!this.customEndpoints && !this.dnsRefreshTimer) {
      void probeBestIpv4(this.hostname, this.port).then(() => {
        if (this.stopped || this.h2Disabled) return;
        this.syncDualSlotsFromDns();
        for (const slot of this.slots) {
          if (!slot.session) this.ensureSlotSession(slot);
        }
      });
      this.dnsRefreshTimer = setInterval(() => {
        if (!this.stopped) {
          void probeBestIpv4(this.hostname, this.port).then(() => {
            if (!this.stopped && !this.h2Disabled) this.syncDualSlotsFromDns();
          });
        }
      }, DNS_CACHE_TTL_MS);
      this.dnsRefreshTimer.unref();
    }

    if (!this.h2Disabled) {
      for (const slot of this.slots) {
        this.ensureSlotSession(slot);
      }
    }
    this.scheduleH1Warmup();
  }

  private clearSlotReconnectTimers(slot: H2Slot): void {
    if (slot.reconnectTimer) {
      clearTimeout(slot.reconnectTimer);
      slot.reconnectTimer = undefined;
    }
    if (slot.reconnectImmediate) {
      clearImmediate(slot.reconnectImmediate);
      slot.reconnectImmediate = undefined;
    }
  }

  private clearSlotPingTimers(slot: H2Slot): void {
    if (slot.pingInitTimer) {
      clearTimeout(slot.pingInitTimer);
      slot.pingInitTimer = undefined;
    }
    if (slot.pingTimer) {
      clearInterval(slot.pingTimer);
      slot.pingTimer = undefined;
    }
  }

  private scheduleSlotReconnect(slot: H2Slot, wasConnected: boolean): void {
    if (this.stopped || this.h2Disabled || slot.session || slot.reconnectTimer || slot.reconnectImmediate) return;
    const schedule = wasConnected ? H2_RECONNECT_DELAYS_MS : H2_COLD_RETRY_DELAYS_MS;
    const delayMs = schedule[Math.min(slot.reconnectAttempt, schedule.length - 1)]!;
    slot.reconnectAttempt++;

    if (delayMs === 0) {
      slot.reconnectImmediate = setImmediate(() => {
        slot.reconnectImmediate = undefined;
        if (!this.stopped && !this.h2Disabled) {
          this.ensureSlotSession(slot);
        }
      });
      slot.reconnectImmediate.unref();
      return;
    }

    slot.reconnectTimer = setTimeout(() => {
      slot.reconnectTimer = undefined;
      if (!this.stopped && !this.h2Disabled) {
        this.ensureSlotSession(slot);
      }
    }, delayMs);
    slot.reconnectTimer.unref();
  }

  private ensureSlotSession(slot: H2Slot): ClientHttp2Session | null {
    if (this.stopped || this.h2Disabled) return null;
    if (slot.session && !slot.session.closed && !slot.session.destroyed) {
      return slot.session;
    }
    this.clearSlotReconnectTimers(slot);
    if (!this.customEndpoints && slot.reconnectAttempt >= 2) {
      const peer = this.slots.find((candidate) => candidate !== slot);
      const ranked = getRankedCachedIps(this.hostname);
      const available = ranked.filter((ip) => ip !== slot.pinnedIp && ip !== peer?.pinnedIp);
      const alternate = peer?.pinnedIp ? selectDiverseIps([peer.pinnedIp, ...available], 2)[1] : available[0];
      if (alternate) {
        slot.pinnedIp = alternate;
        slot.targetHost = alternate;
        slot.edgeLabel = alternate;
        slot.cachedTlsSession = undefined;
      }
    }

    const pinnedIp = slot.pinnedIp ?? (this.customEndpoints ? null : getCachedBestIp(this.hostname));
    const targetHost = pinnedIp ?? slot.targetHost;
    const targetPort = slot.targetPort;
    const servername = isIP(this.hostname) === 0 ? this.hostname : undefined;
    let healthy = false;

    const session = http2Connect(slot.origin, {
      createConnection: () => {
        const socket = tlsConnect({
          ...(this.tlsOptions ?? {}),
          host: targetHost,
          port: targetPort,
          ...(servername ? { servername } : {}),
          ALPNProtocols: ['h2'],
          ...(slot.cachedTlsSession ? { session: slot.cachedTlsSession } : {}),
          lookup: pinnedIp || isIP(targetHost) !== 0 ? undefined : (cachedIpv4Lookup as never),
        });
        socket.setNoDelay(true);
        socket.setKeepAlive(true, 10_000);
        socket.on('session', (tlsSession) => {
          slot.cachedTlsSession = tlsSession;
        });
        return socket;
      },
    });

    slot.session = session;
    this.h2Sessions.add(session);
    slot.ready = false;
    slot.lastPingRttMs = null;
    slot.emaPingMs = null;
    slot.responseLatency = null;
    const setupTimer = setTimeout(() => session.destroy(), H2_SETUP_TIMEOUT_MS);
    setupTimer.unref();

    session.once('remoteSettings', () => {
      clearTimeout(setupTimer);
      if (this.stopped || slot.session !== session) return;
      // An edge can send SETTINGS and immediately drain the connection.
      slot.readyTimer = setTimeout(() => {
        slot.readyTimer = undefined;
        if (this.stopped || slot.session !== session || session.closed || session.destroyed) return;
        const remoteAddr = session.socket?.remoteAddress;
        if (!this.customEndpoints && remoteAddr) {
          slot.pinnedIp = remoteAddr;
          slot.targetHost = remoteAddr;
          slot.edgeLabel = remoteAddr;
        }
        healthy = true;
        slot.ready = true;
        slot.reconnectAttempt = 0;
        this.stopH1Warmup();
        this.startSlotPingLoop(slot, session);
      }, H2_RECONNECT_READY_MS);
      slot.readyTimer.unref();
    });

    const detach = () => {
      if (slot.session !== session) return;
      clearTimeout(slot.readyTimer);
      slot.readyTimer = undefined;
      slot.session = null;
      slot.ready = false;
      this.clearSlotPingTimers(slot);
      this.scheduleH1Warmup();
    };

    session.on('goaway', (_code, lastStreamId) => {
      const previous = this.lastGoawayStream.get(session) ?? Infinity;
      this.lastGoawayStream.set(session, Math.min(previous, lastStreamId));
      detach();
      this.scheduleSlotReconnect(slot, healthy);
      if (!session.closed && !session.destroyed) {
        session.close();
      }
    });

    session.on('error', () => {
      if (pinnedIp && !healthy && !this.customEndpoints) {
        demoteIp(this.hostname, pinnedIp);
      }
      if (slot.session === session) slot.ready = false;
    });

    session.on('close', () => {
      clearTimeout(setupTimer);
      this.h2Sessions.delete(session);
      if (slot.session !== session) return;
      detach();
      this.scheduleSlotReconnect(slot, healthy);
    });

    return session;
  }

  private runSlotPing(slot: H2Slot, session: ClientHttp2Session): void {
    if (this.stopped || slot.session !== session || session.closed || session.destroyed) {
      this.clearSlotPingTimers(slot);
      return;
    }
    let pingDone = false;
    const timeout = setTimeout(() => {
      if (pingDone) return;
      pingDone = true;
      if (slot.session === session) {
        slot.session = null;
        slot.ready = false;
        slot.lastPingRttMs = null;
        slot.emaPingMs = null;
        this.clearSlotPingTimers(slot);
        session.destroy();
        this.scheduleH1Warmup();
        if (!this.stopped && !this.h2Disabled) {
          this.ensureSlotSession(slot);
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
          if (slot.session === session) {
            slot.session = null;
            slot.ready = false;
            slot.lastPingRttMs = null;
            slot.emaPingMs = null;
            this.clearSlotPingTimers(slot);
            session.destroy();
            this.scheduleH1Warmup();
            if (!this.stopped && !this.h2Disabled) {
              this.ensureSlotSession(slot);
            }
          }
          return;
        }
        slot.lastPingRttMs = duration;
        slot.emaPingMs = slot.emaPingMs === null ? duration : slot.emaPingMs * 0.6 + duration * 0.4;
      });
    } catch {
      clearTimeout(timeout);
    }
  }

  private startSlotPingLoop(slot: H2Slot, session: ClientHttp2Session): void {
    this.clearSlotPingTimers(slot);

    // Measure initial PING RTT right after connect so the very first order routes to the fastest cluster.
    this.runSlotPing(slot, session);

    const startInterval = () => {
      if (this.stopped || slot.session !== session || session.closed || session.destroyed) return;
      slot.pingTimer = setInterval(() => {
        this.runSlotPing(slot, session);
      }, this.h2PingIntervalMs);
      slot.pingTimer.unref();
    };

    // Stagger Slot 1 by half an interval so keep-alive PINGs interleave cleanly.
    const staggerMs = slot.index === 0 ? 0 : Math.max(50, Math.floor(this.h2PingIntervalMs / 2));
    if (staggerMs > 0) {
      slot.pingInitTimer = setTimeout(() => {
        slot.pingInitTimer = undefined;
        this.runSlotPing(slot, session);
        startInterval();
      }, staggerMs);
      slot.pingInitTimer.unref();
    } else {
      startInterval();
    }
  }

  private pickBestH2Slot(excludeIndex?: number): H2Slot | null {
    const first = this.slots[0];
    const second = this.slots[1];
    if (!first || first.index === excludeIndex || !this.isSlotReady(first)) {
      return second && second.index !== excludeIndex && this.isSlotReady(second) ? second : null;
    }
    if (!second || second.index === excludeIndex || !this.isSlotReady(second)) return first;

    const now = performance.now();
    const recent = (slot: H2Slot) => {
      const latency = slot.responseLatency;
      return latency && now - latency.sampledAt < H2_RESPONSE_MAX_AGE_MS ? latency : null;
    };
    const firstResponse = recent(first);
    const secondResponse = recent(second);
    if (firstResponse && !secondResponse) {
      return this.chooseWithStandby(first, firstResponse, second, now);
    }
    if (secondResponse && !firstResponse) {
      return this.chooseWithStandby(second, secondResponse, first, now);
    }

    // Compare response times with response times, and PINGs with PINGs.
    const firstScore = (firstResponse?.averageMs ?? first.emaPingMs ?? 15) + first.inFlight * 2;
    const secondScore = (secondResponse?.averageMs ?? second.emaPingMs ?? 15) + second.inFlight * 2;
    if (this.preferredH2Slot && Math.abs(firstScore - secondScore) <= H2_ROUTE_SWITCH_MARGIN_MS) {
      return this.preferredH2Slot;
    }
    this.preferredH2Slot = firstScore <= secondScore ? first : second;
    return this.preferredH2Slot;
  }

  private chooseWithStandby(primary: H2Slot, response: H2ResponseLatency, standby: H2Slot, now: number): H2Slot {
    this.preferredH2Slot = primary;
    // Refresh an idle route with one real reply. The PING is a guard against a clearly slower connection.
    if (now >= this.nextH2TrialAt && standby.inFlight === 0 && standby.emaPingMs !== null &&
        standby.emaPingMs <= response.averageMs + H2_ROUTE_SWITCH_MARGIN_MS) {
      this.nextH2TrialAt = now + H2_RESPONSE_MAX_AGE_MS;
      return standby;
    }
    return primary;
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

  private scheduleH1Warmup(): void {
    if (this.stopped || this.h1WarmupTimer || this.h1WarmupDelay ||
        this.slots.some((slot) => this.isSlotReady(slot))) return;
    this.h1WarmupDelay = setTimeout(() => {
      this.h1WarmupDelay = undefined;
      this.startH1Warmup();
    }, this.h2Disabled ? 0 : H1_FALLBACK_WARMUP_DELAY_MS);
    this.h1WarmupDelay.unref();
  }

  private stopH1Warmup(): void {
    clearTimeout(this.h1WarmupDelay);
    this.h1WarmupDelay = undefined;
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
    this.stopH1Warmup();
    if (this.dnsRefreshTimer) {
      clearInterval(this.dnsRefreshTimer);
      this.dnsRefreshTimer = undefined;
    }
    for (const slot of this.slots) {
      clearTimeout(slot.readyTimer);
      this.clearSlotPingTimers(slot);
      this.clearSlotReconnectTimers(slot);
      slot.session = null;
      slot.ready = false;
    }
    for (const session of this.h2Sessions) session.destroy();
    this.agent.destroy();
  }

  private parseReplyPayload(
    statusCode: number | undefined,
    contentEncoding: string | undefined,
    rawBody: Buffer,
  ): string {
    if (!statusCode || statusCode < 200 || statusCode >= 300) {
      throw new ReplyFailure('unknown', `Zalo trả về mã HTTP ${statusCode ?? 0}.`);
    }
    let outer: { error_code?: number | string; error_message?: string; data?: string };
    let inner: { error_code?: number | string; error_message?: string; data?: { msgId?: string | number } };
    try {
      const rawText = decodeBody(rawBody, contentEncoding);
      outer = JSON.parse(rawText) as { error_code?: number | string; error_message?: string; data?: string };
    } catch {
      throw new Error('Không đọc được phản hồi xác nhận từ Zalo.');
    }
    if (Number.isFinite(Number(outer?.error_code)) && Number(outer.error_code) !== 0) {
      throw new ReplyFailure('rejected', outer.error_message || 'Zalo từ chối gửi tin nhắn.');
    }
    if (Number(outer?.error_code) !== 0 || typeof outer.data !== 'string') {
      throw new Error('Không đọc được phản hồi xác nhận từ Zalo.');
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
    if (Number.isFinite(Number(inner?.error_code)) && Number(inner.error_code) !== 0) {
      throw new ReplyFailure('rejected', inner.error_message || 'Zalo không chấp nhận phản hồi.');
    }
    const msgId = inner.data?.msgId;
    if (Number(inner.error_code) !== 0 || !msgId) {
      throw new Error('Zalo không xác nhận mã tin nhắn đã gửi.');
    }
    return String(msgId);
  }

  private sendViaH2Slot(
    slot: H2Slot,
    useQuote: boolean,
    body: Buffer,
    deadline: number,
    attempts: ReplyAttempt[],
  ): Promise<FastSendResult> {
    const session = slot.session;
    const started = performance.now();
    if (!session || !this.isSlotReady(slot) || started >= deadline) {
      return Promise.reject(new ReplyFailure('retryable', 'Kết nối HTTP/2 chưa sẵn sàng.'));
    }

    return new Promise<FastSendResult>((resolve, reject) => {
      let settled = false;
      let responseHeadersMs: number | null = null;
      const edge = slot.edgeLabel;
      slot.inFlight++;

      const done = (err: Error | null, value?: FastSendResult, retryReason?: ReplyAttempt['retryReason']) => {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        slot.inFlight = Math.max(0, slot.inFlight - 1);
        const failure = err && (err instanceof ReplyFailure ? err : new ReplyFailure('unknown', err.message));
        attempts.push({
          protocol: 'h2', edge, reusedSocket: true, responseHeadersMs,
          totalMs: performance.now() - started, outcome: failure ? failure.outcome : 'confirmed',
          retryReason,
        });
        if (value && responseHeadersMs !== null && slot.session === session) {
          const sampledAt = started + responseHeadersMs;
          const previous = slot.responseLatency;
          if (!previous || sampledAt - previous.sampledAt >= H2_RESPONSE_MAX_AGE_MS) {
            slot.responseLatency = { averageMs: responseHeadersMs, sampledAt, count: 1 };
          } else if (sampledAt >= previous.sampledAt) {
            const count = previous.count + 1;
            const averageMs = previous.averageMs + (responseHeadersMs - previous.averageMs) / Math.min(count, 5);
            slot.responseLatency = { averageMs, sampledAt, count };
          }
        }
        if (failure) reject(failure);
        else resolve(value!);
      };

      let timeout: NodeJS.Timeout | undefined;
      let stream;
      try {
        const headers: OutgoingHttpHeaders = {
          ...(useQuote ? this.h2QuoteHeaders : this.h2SendHeaders),
          'content-length': body.length,
        };
        stream = session.request(headers, { endStream: false });
      } catch (err) {
        done(new ReplyFailure('retryable', err instanceof Error ? err.message : String(err)), undefined, 'h2-request-error');
        return;
      }

      let statusCode: number | undefined;
      let contentEncoding: string | undefined;
      const chunks: Buffer[] = [];

      timeout = setTimeout(() => {
        done(new ReplyFailure('unknown', 'Hết thời gian chờ phản hồi từ Zalo.'));
        stream.close(http2Constants.NGHTTP2_CANCEL);
      }, Math.max(1, deadline - performance.now()));

      stream.on('response', (headers) => {
        responseHeadersMs = performance.now() - started;
        const rawStatus = headers[':status'];
        statusCode = typeof rawStatus === 'number' ? rawStatus : Number(rawStatus);
        const enc = headers['content-encoding'];
        contentEncoding = Array.isArray(enc) ? enc[0] : enc;
      });

      stream.on('data', (chunk: Buffer) => chunks.push(chunk));

      stream.on('end', () => {
        try {
          const msgId = this.parseReplyPayload(statusCode, contentEncoding, Buffer.concat(chunks));
          const pingRttMs = slot.lastPingRttMs !== null ? Number(slot.lastPingRttMs.toFixed(1)) : null;
          done(null, {
            msgId,
            reusedSocket: true,
            protocol: 'h2',
            edgeIp: edge,
            pingRttMs,
          });
        } catch (err) {
          done(err instanceof Error ? err : new Error('Không đọc được phản hồi xác nhận từ Zalo.'));
        }
      });

      const interrupted = () => {
        const last = this.lastGoawayStream.get(session);
        let retryReason: ReplyAttempt['retryReason'];
        if (responseHeadersMs === null) {
          if (stream.rstCode === http2Constants.NGHTTP2_REFUSED_STREAM) {
            retryReason = 'h2-refused-stream';
          } else if (last !== undefined && stream.id !== undefined && stream.id > last) {
            retryReason = 'h2-goaway';
          }
        }
        done(new ReplyFailure(
          retryReason ? 'retryable' : 'unknown',
          retryReason ? 'HTTP/2 từ chối stream trước khi xử lý.' : 'Kết nối HTTP/2 đóng trước khi Zalo xác nhận.',
        ), undefined, retryReason);
      };
      // Node emits close even after error. Classify the final reset code and GOAWAY there.
      stream.on('error', () => {});
      stream.on('close', interrupted);

      stream.end(body);
    });
  }

  private sendViaH1(path: string, body: Buffer, deadline: number, attempts: ReplyAttempt[]): Promise<FastSendResult> {
    const started = performance.now();
    if (this.stopped || started >= deadline) {
      return Promise.reject(new ReplyFailure('retryable', 'Hết thời gian chuyển kết nối gửi phản hồi.'));
    }
    return new Promise<FastSendResult>((resolve, reject) => {
      let settled = false;
      let responseHeadersMs: number | null = null;
      let edge = this.hostname;
      let reusedSocket = false;
      const done = (err: Error | null, value?: FastSendResult) => {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        const failure = err && (err instanceof ReplyFailure ? err : new ReplyFailure('unknown', err.message));
        attempts.push({
          protocol: 'h1', edge, reusedSocket, responseHeadersMs,
          totalMs: performance.now() - started, outcome: failure ? failure.outcome : 'confirmed',
        });
        if (failure) reject(failure);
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
        },
        (res) => {
          responseHeadersMs = performance.now() - started;
          reusedSocket = req.reusedSocket;
          edge = res.socket?.remoteAddress ?? this.hostname;
          const closedByServer = res.headers.connection?.toLowerCase() === 'close';
          const chunks: Buffer[] = [];
          res.on('data', (chunk: Buffer) => chunks.push(chunk));
          res.on('end', () => {
            if (closedByServer && this.h1WarmupTimer && !this.stopped) {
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
              done(null, { msgId, reusedSocket, protocol: 'h1', edgeIp: edge, pingRttMs: null });
            } catch (err) {
              done(err instanceof Error ? err : new Error('Không đọc được phản hồi xác nhận từ Zalo.'));
            }
          });
          res.on('error', (err) => done(err));
        },
      );

      const timeout = setTimeout(() => {
        req.destroy(new ReplyFailure('unknown', 'Hết thời gian chờ phản hồi từ Zalo.'));
      }, Math.max(1, deadline - performance.now()));
      req.on('socket', (socket: Socket) => {
        reusedSocket = req.reusedSocket;
        edge = socket.remoteAddress ?? edge;
        socket.setNoDelay(true);
      });
      req.on('error', (err) => done(err));
      req.end(body);
    });
  }

  async sendGroupReply(
    target: ReplyTarget, text: string, quote = true, mention = false, replyDeadline = Infinity,
  ): Promise<FastSendResult> {
    const started = performance.now();
    const deadline = Math.min(started + this.requestTimeoutMs, replyDeadline);
    const cleanText = text.trim();
    if (!cleanText) {
      throw new ReplyFailure('rejected', 'Nội dung câu trả lời không được để trống.');
    }

    if (quote && !canQuoteReply(target)) {
      throw new ReplyFailure('rejected', 'Tin gốc thiếu dữ liệu để gửi phản hồi có trích dẫn.');
    }
    const useQuote = quote;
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
    const body = encodeBase64FormParam(encrypted);
    const prepareMs = performance.now() - started;

    const attempts: ReplyAttempt[] = [];
    try {
      const primary = this.pickBestH2Slot();
      if (primary) {
        try {
          return { ...await this.sendViaH2Slot(primary, useQuote, body, deadline, attempts), attempts, prepareMs };
        } catch (error) {
          if (!(error instanceof ReplyFailure) || error.outcome !== 'retryable') throw error;
        }
        const backup = this.pickBestH2Slot(primary.index);
        if (backup) {
          try {
            return { ...await this.sendViaH2Slot(backup, useQuote, body, deadline, attempts), attempts, prepareMs };
          } catch (error) {
            if (!(error instanceof ReplyFailure) || error.outcome !== 'retryable') throw error;
          }
        }
      }
      return { ...await this.sendViaH1(path, body, deadline, attempts), attempts, prepareMs };
    } catch (error) {
      if (error instanceof ReplyFailure) {
        error.attempts = attempts;
        error.prepareMs = prepareMs;
      }
      throw error;
    }
  }
}
