import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { BotPool, PoolError } from './bot-pool.js';
import { FilterStore } from './filter-store.js';
import { collectFilterDetails, evaluateFilter, fastMatchFilter } from './keyword-matcher.js';
import { ReplyFailure } from './types.js';
import type {
  FeedMessage,
  IncomingMessage,
  MessageHubEvent,
  ReplyAttempt,
  ReplyReceipt,
  ReplyTarget,
  ZaloLiveSession,
} from './types.js';

interface StoredEntry {
  message: FeedMessage;
  target: ReplyTarget;
  dedupeKey: string;
  fullContent: string;
  wsEndpoint?: string;
  backup?: { botId: string; target: ReplyTarget };
}

function replyTarget(incoming: IncomingMessage): ReplyTarget {
  return {
    threadId: incoming.threadId,
    isGroup: incoming.isGroup,
    senderId: incoming.senderId,
    senderName: incoming.senderName,
    quote: incoming.quote,
  };
}

interface ReplySample {
  ownerId: string;
  mode: 'auto' | 'manual';
  outcome: FeedMessage['status'];
  backupUsed: boolean;
  dispatchMs: number;
  totalMs: number;
  decodeMs: number | null;
  filterMs: number | null;
  prepareMs: number | null;
  wsEndpoint?: string;
  wsLagMs: number | null;
  attempts: ReplyAttempt[];
}

function percentiles(values: number[]) {
  if (values.length === 0) return null;
  values.sort((a, b) => a - b);
  const at = (p: number) => Number(values[Math.ceil(p * values.length) - 1]!.toFixed(3));
  return { count: values.length, p50: at(0.5), p95: at(0.95), p99: at(0.99) };
}

const MAX_MESSAGES_PER_USER = 200;
const MAX_SEEN_KEYS = 4000;
const MAX_CONTENT_LENGTH = 2000;
const IDLE_EMIT_COALESCE_MS = 40;
const MAX_REPLY_SAMPLES = 4096;
const REPLY_DEADLINE_MS = 10_000;

export class MessageHub {
  private readonly byOwner = new Map<string, StoredEntry[]>();
  private readonly byId = new Map<string, StoredEntry>();
  private readonly byKey = new Map<string, StoredEntry>();
  private readonly seenKeys = new Set<string>();
  private readonly inFlightKeys = new Set<string>();
  private readonly replySamples: ReplySample[] = [];
  private nextReplySample = 0;
  private readonly listeners = new Set<(ownerId: string, event: MessageHubEvent) => void>();
  private readonly queuedFastAdds = new Map<string, FeedMessage[]>();
  private readonly queuedNormalAdds = new Map<string, FeedMessage[]>();
  private readonly pendingDelayedTimers = new Map<string, NodeJS.Timeout>();

  constructor(
    private readonly pool: BotPool,
    private readonly filters: FilterStore,
  ) {
    this.pool.onMessage((incoming, session) => {
      this.handleIncoming(incoming, session);
    });
  }

  subscribe(listener: (ownerId: string, event: MessageHubEvent) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emitRaw(ownerId: string, event: MessageHubEvent): void {
    if (this.listeners.size === 0) return;
    for (const listener of this.listeners) {
      try {
        listener(ownerId, event);
      } catch {
        // Isolate subscriber errors.
      }
    }
  }

  private clearQueuedForOwner(ownerId: string): void {
    this.queuedFastAdds.delete(ownerId);
    this.queuedNormalAdds.delete(ownerId);
    const timer = this.pendingDelayedTimers.get(ownerId);
    if (timer) {
      clearTimeout(timer);
      this.pendingDelayedTimers.delete(ownerId);
    }
  }

  private flushFastAdds(ownerId: string): void {
    const queue = this.queuedFastAdds.get(ownerId);
    if (!queue || queue.length === 0) return;
    this.queuedFastAdds.delete(ownerId);
    for (let i = 0; i < queue.length; i++) {
      this.emitRaw(ownerId, { type: 'add', message: queue[i]! });
    }
  }

  private flushNormalAdds(ownerId: string): void {
    const timer = this.pendingDelayedTimers.get(ownerId);
    if (timer) {
      clearTimeout(timer);
      this.pendingDelayedTimers.delete(ownerId);
    }
    const queue = this.queuedNormalAdds.get(ownerId);
    if (!queue || queue.length === 0) return;
    this.queuedNormalAdds.delete(ownerId);
    for (let i = 0; i < queue.length; i++) {
      this.emitRaw(ownerId, { type: 'add', message: queue[i]! });
    }
  }

  private emitReset(ownerId: string): void {
    this.clearQueuedForOwner(ownerId);
    if (this.listeners.size === 0) return;
    this.emitRaw(ownerId, { type: 'reset', messages: this.list(ownerId) });
  }

  private scheduleAdd(ownerId: string, message: FeedMessage, priority: 'instant' | 'fast' | 'normal'): void {
    if (this.listeners.size === 0) return;
    if (priority === 'instant') {
      // Matched manual order: deliver delta immediately (0ms delay) so user can tap immediately.
      this.flushFastAdds(ownerId);
      this.emitRaw(ownerId, { type: 'add', message });
      return;
    }
    if (priority === 'fast') {
      let queue = this.queuedFastAdds.get(ownerId);
      if (!queue) {
        queue = [];
        this.queuedFastAdds.set(ownerId, queue);
        setImmediate(() => {
          this.flushFastAdds(ownerId);
        });
      }
      queue.push(message);
      return;
    }
    let queue = this.queuedNormalAdds.get(ownerId);
    if (!queue) {
      queue = [];
      this.queuedNormalAdds.set(ownerId, queue);
    }
    queue.push(message);
    if (!this.pendingDelayedTimers.has(ownerId)) {
      const timer = setTimeout(() => {
        this.flushNormalAdds(ownerId);
      }, IDLE_EMIT_COALESCE_MS);
      timer.unref();
      this.pendingDelayedTimers.set(ownerId, timer);
    }
  }

  private emitUpdate(ownerId: string, message: FeedMessage): void {
    if (this.listeners.size === 0) return;
    // Guarantee ordering: flush any pending add for this owner before sending its update.
    this.flushFastAdds(ownerId);
    this.emitRaw(ownerId, { type: 'update', message });
  }

  list(ownerId: string): FeedMessage[] {
    const entries = this.byOwner.get(ownerId);
    return entries ? entries.map((e) => e.message) : [];
  }

  replyStats(ownerId: string) {
    const all = this.replySamples.filter((sample) => sample.ownerId === ownerId);
    const summarize = (mode: ReplySample['mode']) => {
      const samples = all.filter((sample) => sample.mode === mode);
      const byRoute = new Map<string, ReplyAttempt[]>();
      const byEndpoint = new Map<string, ReplySample[]>();
      const retryReasons = new Map<NonNullable<ReplyAttempt['retryReason']>, number>();
      for (const sample of samples) {
        if (sample.wsEndpoint) {
          const received = byEndpoint.get(sample.wsEndpoint);
          if (received) received.push(sample);
          else byEndpoint.set(sample.wsEndpoint, [sample]);
        }
        for (const attempt of sample.attempts) {
          const key = `${attempt.protocol} ${attempt.reusedSocket ? 'warm' : 'cold'} ${attempt.edge}`;
          const route = byRoute.get(key);
          if (route) route.push(attempt);
          else byRoute.set(key, [attempt]);
          if (attempt.retryReason) {
            retryReasons.set(attempt.retryReason, (retryReasons.get(attempt.retryReason) ?? 0) + 1);
          }
        }
      }
      return {
        count: samples.length,
        confirmed: samples.filter((sample) => sample.outcome === 'accepted').length,
        failed: samples.filter((sample) => sample.outcome === 'failed').length,
        unknown: samples.filter((sample) => sample.outcome === 'unknown').length,
        switchedRoute: samples.filter((sample) => sample.attempts.length > 1).length,
        backupUsed: samples.filter((sample) => sample.backupUsed).length,
        warm: samples.filter((sample) => sample.attempts.at(-1)?.reusedSocket === true).length,
        unclassified: samples.filter((sample) => sample.attempts.length === 0).length,
        totalMs: percentiles(samples.map((sample) => sample.totalMs)),
        confirmedMs: percentiles(samples.filter((sample) => sample.outcome === 'accepted').map((sample) => sample.totalMs)),
        dispatchMs: percentiles(samples.map((sample) => sample.dispatchMs)),
        decodeMs: percentiles(samples.flatMap((sample) => sample.decodeMs ?? [])),
        filterMs: percentiles(samples.flatMap((sample) => sample.filterMs ?? [])),
        prepareMs: percentiles(samples.flatMap((sample) => sample.prepareMs ?? [])),
        wsLagMs: percentiles(samples.flatMap((sample) => sample.wsLagMs ?? [])),
        ingress: [...byEndpoint].map(([endpoint, received]) => ({
          endpoint,
          count: received.length,
          wsLagMs: percentiles(received.flatMap((sample) => sample.wsLagMs ?? [])),
        })),
        retryReasons: Object.fromEntries(retryReasons),
        routes: [...byRoute].map(([route, attempts]) => ({
          route,
          count: attempts.length,
          confirmed: attempts.filter((attempt) => attempt.outcome === 'confirmed').length,
          unknown: attempts.filter((attempt) => attempt.outcome === 'unknown').length,
          retryable: attempts.filter((attempt) => attempt.outcome === 'retryable').length,
          rejected: attempts.filter((attempt) => attempt.outcome === 'rejected').length,
          responseHeadersMs: percentiles(attempts.flatMap((attempt) => attempt.responseHeadersMs ?? [])),
          totalMs: percentiles(attempts.map((attempt) => attempt.totalMs)),
        })),
      };
    };
    return { auto: summarize('auto'), manual: summarize('manual') };
  }

  private recordReply(entry: StoredEntry, totalMs: number, filterMs: number | null): void {
    const { message } = entry;
    const wsEndpoint = message.replyMode === 'auto' ? entry.wsEndpoint : undefined;
    this.replySamples[this.nextReplySample] = {
      ownerId: message.ownerId,
      mode: message.replyMode!,
      outcome: message.status,
      backupUsed: message.replyBotAccountId !== null && message.replyBotAccountId !== message.botAccountId,
      dispatchMs: message.replyLocalMs!,
      totalMs,
      decodeMs: message.replyMode === 'auto' ? message.decodeMs : null,
      filterMs,
      prepareMs: message.replyPrepareMs,
      wsEndpoint,
      wsLagMs: wsEndpoint ? message.wsLagMs : null,
      attempts: message.replyAttempts,
    };
    this.nextReplySample = (this.nextReplySample + 1) % MAX_REPLY_SAMPLES;
  }

  private remember(key: string): void {
    this.seenKeys.delete(key);
    this.seenKeys.add(key);
    if (this.seenKeys.size > MAX_SEEN_KEYS) {
      const oldest = this.seenKeys.keys().next().value;
      if (oldest !== undefined) this.seenKeys.delete(oldest);
    }
  }

  clear(ownerId: string): void {
    const entries = this.byOwner.get(ownerId);
    if (!entries || entries.length === 0) return;
    for (const entry of entries) {
      this.byId.delete(entry.message.id);
      this.byKey.delete(entry.dedupeKey);
    }
    this.byOwner.set(ownerId, []);
    this.emitReset(ownerId);
  }

  reevaluateUserMessages(ownerId: string): void {
    const entries = this.byOwner.get(ownerId);
    if (!entries || entries.length === 0) return;
    const compiled = this.filters.getCompiled(ownerId);
    for (const entry of entries) {
      if (entry.message.status === 'accepted' || entry.message.status === 'accepting' ||
          entry.message.status === 'unknown') continue;
      const result = evaluateFilter(compiled, entry.message.groupId, entry.fullContent);
      entry.message.matched = result.matched;
      entry.message.matchedKeywords = result.matchedKeywords;
      entry.message.excludedBy = result.excludedBy;
    }
    this.emitReset(ownerId);
  }

  handleIncoming(incoming: IncomingMessage, session: ZaloLiveSession): void {
    const ownerId = incoming.ownerId;
    if (!ownerId || !incoming.isGroup || incoming.isSelf) return;
    if (typeof incoming.content !== 'string' || !incoming.msgId) return;
    if (!incoming.content.trim()) return;
    if (this.pool.isManagedAccount(incoming.senderId)) return;

    const dedupeKey = `${ownerId}:${incoming.threadId}:${incoming.msgId}`;
    const existing = this.byKey.get(dedupeKey);
    if (existing) {
      if (existing.message.replyCanRetry && existing.message.botId !== incoming.botId &&
          !existing.backup && this.filters.peek(ownerId).fallbackBot) {
        existing.backup = { botId: incoming.botId, target: replyTarget(incoming) };
      }
      return;
    }
    if (this.seenKeys.has(dedupeKey) || this.inFlightKeys.has(dedupeKey)) return;
    const hrStart = incoming.wsArrivedAt ?? performance.now();
    const receivedAt = Date.now();
    this.remember(dedupeKey);

    const compiled = this.filters.getCompiled(ownerId);
    const settings = this.filters.peek(ownerId);
    const content =
      incoming.content.length > MAX_CONTENT_LENGTH
        ? incoming.content.slice(0, MAX_CONTENT_LENGTH)
        : incoming.content;
    const filterStarted = performance.now();
    const fastEval = fastMatchFilter(compiled, incoming.threadId, incoming.content);
    const filterMs = performance.now() - filterStarted;
    const shouldAutoAccept = fastEval.matched && settings.autoAccept;

    // HOT PATH FIRST: launch TLS/HTTP2 write BEFORE highlight arrays, UUID allocation, or SSE!
    const target = replyTarget(incoming);
    let autoPromise: Promise<ReplyReceipt> | null = null;
    let autoLocalMs: number | null = null;
    if (shouldAutoAccept) {
      this.inFlightKeys.add(dedupeKey);
      autoPromise = this.sendReply(session, target, settings.replyText, hrStart + REPLY_DEADLINE_MS);
      autoLocalMs = Number((performance.now() - hrStart).toFixed(2));
    }

    const evalResult = collectFilterDetails(compiled, fastEval);
    const rawLag = incoming.wsLagMs === undefined ? receivedAt - incoming.timestamp : incoming.wsLagMs;
    const wsLagMs = rawLag !== null && Number.isFinite(rawLag) && rawLag >= 0 && rawLag <= 60_000
      ? Math.round(rawLag) : null;

    const message: FeedMessage = {
      id: randomUUID(),
      ownerId,
      botId: incoming.botId,
      botAccountId: incoming.botAccountId,
      groupId: incoming.threadId,
      groupName: this.pool.groupName(incoming.botId, incoming.threadId),
      msgId: incoming.msgId,
      senderId: incoming.senderId,
      senderName: incoming.senderName,
      content,
      timestamp: incoming.timestamp,
      receivedAt,
      matched: evalResult.matched,
      matchedKeywords: evalResult.matchedKeywords,
      excludedBy: evalResult.excludedBy,
      status: shouldAutoAccept ? 'accepting' : 'new',
      replyMode: shouldAutoAccept ? 'auto' : null,
      replyBotAccountId: shouldAutoAccept ? session.accountId : null,
      replyLatencyMs: null,
      replyLocalMs: autoLocalMs,
      decodeMs: incoming.decodeMs ?? null,
      wsLagMs,
      replyProtocol: null,
      replyEdgeIp: null,
      replyPingMs: null,
      replyReusedSocket: null,
      replyAttempts: [],
      replyPrepareMs: null,
      replyCanRetry: true,
      replyTextUsed: null,
      replyError: null,
      repliedAt: null,
    };

    const entry: StoredEntry = { message, target, dedupeKey, fullContent: incoming.content, wsEndpoint: incoming.wsEndpoint };

    let list = this.byOwner.get(ownerId);
    if (!list) {
      list = [];
      this.byOwner.set(ownerId, list);
    }
    list.unshift(entry);
    this.byId.set(message.id, entry);
    this.byKey.set(dedupeKey, entry);
    while (list.length > MAX_MESSAGES_PER_USER) {
      const removed = list.pop();
      if (removed) {
        this.byId.delete(removed.message.id);
        this.byKey.delete(removed.dedupeKey);
      }
    }

    if (autoPromise) {
      void this.finalizeReply(entry, autoPromise, settings.replyText, 'auto', hrStart, autoLocalMs!,
        settings.fallbackBot, filterMs);
      this.scheduleAdd(ownerId, message, 'fast');
      return;
    }

    this.scheduleAdd(ownerId, message, evalResult.matched ? 'instant' : 'normal');
  }

  async accept(ownerId: string, messageId: string, overrideText?: string): Promise<FeedMessage> {
    const entry = this.byId.get(messageId);
    if (!entry || entry.message.ownerId !== ownerId) {
      throw new PoolError(404, 'Không tìm thấy đơn/tin nhắn này.');
    }
    if (entry.message.status === 'accepted' || entry.message.status === 'unknown' ||
        !entry.message.replyCanRetry) {
      return entry.message;
    }
    if (entry.message.status === 'accepting') {
      throw new PoolError(409, 'Đang gửi phản hồi nhận đơn này.');
    }

    const settings = this.filters.peek(ownerId);
    const primary = this.pool.getLiveSession(entry.message.botId);
    const backup = !primary && settings.fallbackBot ? entry.backup : undefined;
    const session = primary ?? (backup && this.pool.getLiveSession(backup.botId));
    if (!session) {
      throw new PoolError(503, 'Bot của tin nhắn này hiện không online.');
    }

    const text = (overrideText?.trim() || settings.replyText).trim();
    if (!text) {
      throw new PoolError(400, 'Chưa cấu hình nội dung câu trả lời nhận đơn.');
    }

    const hrStart = performance.now();
    entry.message.status = 'accepting';
    this.inFlightKeys.add(entry.dedupeKey);
    entry.message.replyMode = 'manual';
    entry.message.replyError = null;
    entry.message.replyBotAccountId = session.accountId;

    // Put encrypted POST frame onto the hot socket BEFORE any SSE serialization.
    const replyPromise = this.sendReply(session, backup?.target ?? entry.target, text, hrStart + REPLY_DEADLINE_MS);
    const localMs = Number((performance.now() - hrStart).toFixed(2));
    this.emitUpdate(ownerId, entry.message);
    await this.finalizeReply(entry, replyPromise, text, 'manual', hrStart, localMs, settings.fallbackBot && !backup);
    return entry.message;
  }

  private async sendReply(
    session: ZaloLiveSession, target: ReplyTarget, text: string, deadline: number,
  ): Promise<ReplyReceipt> {
    return session.replyMessage(target, text, true, false, deadline);
  }

  private async finalizeReply(
    entry: StoredEntry,
    replyPromise: Promise<ReplyReceipt>,
    text: string,
    mode: 'manual' | 'auto',
    hrStart: number,
    localMs: number,
    allowBackup: boolean,
    filterMs: number | null = null,
  ): Promise<void> {
    const previousAttempts: ReplyAttempt[] = [];
    try {
      const receipt = await replyPromise.catch((error: unknown) => {
        const deadline = hrStart + REPLY_DEADLINE_MS;
        const backup = allowBackup && entry.backup;
        if (!(error instanceof ReplyFailure) || error.outcome !== 'retryable' || !backup) throw error;
        if (performance.now() >= deadline) throw error;
        const session = this.pool.getLiveSession(backup.botId);
        if (!session || session.accountId === entry.message.replyBotAccountId) throw error;
        previousAttempts.push(...(error.attempts ?? []));
        entry.message.replyBotAccountId = session.accountId;
        return this.sendReply(session, backup.target, text, deadline);
      });
      entry.message.status = 'accepted';
      entry.message.replyMode = mode;
      entry.message.replyTextUsed = text;
      entry.message.replyError = null;
      entry.message.replyLocalMs = localMs;
      entry.message.replyProtocol = receipt.protocol ?? null;
      entry.message.replyEdgeIp = receipt.edgeIp ?? null;
      entry.message.replyPingMs = typeof receipt.pingRttMs === 'number' ? receipt.pingRttMs : null;
      entry.message.replyReusedSocket = receipt.reusedSocket ?? null;
      entry.message.replyAttempts = [...previousAttempts, ...(receipt.attempts ?? [])];
      entry.message.replyPrepareMs = receipt.prepareMs ?? null;
      entry.message.replyCanRetry = false;
      entry.message.replyLatencyMs = Math.max(1, Math.round(performance.now() - hrStart));
      entry.message.repliedAt = Date.now();
    } catch (error) {
      const failure = error instanceof ReplyFailure ? error : null;
      entry.message.status = !failure || failure.outcome === 'unknown' ? 'unknown' : 'failed';
      entry.message.replyCanRetry = failure?.outcome === 'retryable';
      entry.message.replyAttempts = [...previousAttempts, ...(failure?.attempts ?? [])];
      entry.message.replyPrepareMs = failure?.prepareMs ?? null;
      entry.message.replyMode = mode;
      entry.message.replyLocalMs = localMs;
      entry.message.replyError =
        error instanceof Error && error.message ? error.message : 'Gửi phản hồi nhận đơn thất bại.';
    }
    this.inFlightKeys.delete(entry.dedupeKey);
    this.remember(entry.dedupeKey);
    this.recordReply(entry, performance.now() - hrStart, filterMs);
    if (this.byId.has(entry.message.id)) this.emitUpdate(entry.message.ownerId, entry.message);
  }
}
