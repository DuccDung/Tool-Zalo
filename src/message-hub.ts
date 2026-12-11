import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { BotPool, PoolError } from './bot-pool.js';
import { FilterStore } from './filter-store.js';
import { collectFilterDetails, evaluateFilter, fastMatchFilter } from './keyword-matcher.js';
import type {
  FeedMessage,
  IncomingMessage,
  MessageHubEvent,
  ReplyReceipt,
  ReplyTarget,
  ZaloLiveSession,
} from './types.js';

interface StoredEntry {
  message: FeedMessage;
  target: ReplyTarget;
}

const MAX_MESSAGES_PER_USER = 200;
const MAX_SEEN_KEYS = 4000;
const MAX_CONTENT_LENGTH = 2000;
const IDLE_EMIT_COALESCE_MS = 40;

export class MessageHub {
  private readonly byOwner = new Map<string, StoredEntry[]>();
  private readonly byId = new Map<string, StoredEntry>();
  private readonly seenKeys = new Map<string, number>();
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

  clear(ownerId: string): void {
    const entries = this.byOwner.get(ownerId);
    if (!entries || entries.length === 0) return;
    for (const entry of entries) {
      this.byId.delete(entry.message.id);
    }
    this.byOwner.set(ownerId, []);
    this.emitReset(ownerId);
  }

  reevaluateUserMessages(ownerId: string): void {
    const entries = this.byOwner.get(ownerId);
    if (!entries || entries.length === 0) return;
    const compiled = this.filters.getCompiled(ownerId);
    for (const entry of entries) {
      if (entry.message.status === 'accepted' || entry.message.status === 'accepting') continue;
      const result = evaluateFilter(compiled, entry.message.groupId, entry.message.content);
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
    if (this.seenKeys.has(dedupeKey)) return;
    const hrStart = incoming.wsArrivedAt ?? performance.now();
    const receivedAt = Date.now();
    this.seenKeys.set(dedupeKey, receivedAt);
    if (this.seenKeys.size > MAX_SEEN_KEYS) {
      const oldest = this.seenKeys.keys().next().value;
      if (oldest !== undefined) this.seenKeys.delete(oldest);
    }

    const compiled = this.filters.getCompiled(ownerId);
    const settings = this.filters.peek(ownerId);
    const content =
      incoming.content.length > MAX_CONTENT_LENGTH
        ? incoming.content.slice(0, MAX_CONTENT_LENGTH)
        : incoming.content;
    const fastEval = fastMatchFilter(compiled, incoming.threadId, content);
    const shouldAutoAccept = fastEval.matched && settings.autoAccept;

    // HOT PATH FIRST: launch TLS/HTTP2 write BEFORE highlight arrays, UUID allocation, or SSE!
    let target: ReplyTarget | null = null;
    let autoPromise: Promise<ReplyReceipt> | null = null;
    let autoLocalMs: number | null = null;
    if (shouldAutoAccept) {
      target = {
        threadId: incoming.threadId,
        isGroup: incoming.isGroup,
        senderId: incoming.senderId,
        senderName: incoming.senderName,
        quote: incoming.quote,
      };
      autoPromise = session.replyMessage(target, settings.replyText, true, false);
      autoLocalMs = Number((performance.now() - hrStart).toFixed(2));
    } else {
      target = {
        threadId: incoming.threadId,
        isGroup: incoming.isGroup,
        senderId: incoming.senderId,
        senderName: incoming.senderName,
        quote: incoming.quote,
      };
    }

    const evalResult = collectFilterDetails(compiled, fastEval);
    const rawLag = receivedAt - incoming.timestamp;
    const wsLagMs = Number.isFinite(rawLag) && rawLag >= 0 && rawLag <= 60_000 ? Math.round(rawLag) : null;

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
      replyLatencyMs: null,
      replyLocalMs: autoLocalMs,
      decodeMs: incoming.decodeMs ?? null,
      wsLagMs,
      replyProtocol: null,
      replyEdgeIp: null,
      replyPingMs: null,
      replyReusedSocket: null,
      replyTextUsed: null,
      replyError: null,
      repliedAt: null,
    };

    const entry: StoredEntry = { message, target };

    let list = this.byOwner.get(ownerId);
    if (!list) {
      list = [];
      this.byOwner.set(ownerId, list);
    }
    list.unshift(entry);
    this.byId.set(message.id, entry);
    while (list.length > MAX_MESSAGES_PER_USER) {
      const removed = list.pop();
      if (removed) this.byId.delete(removed.message.id);
    }

    if (autoPromise) {
      void this.finalizeReply(entry, autoPromise, settings.replyText, 'auto', hrStart, autoLocalMs!);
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
    if (entry.message.status === 'accepted') {
      return entry.message;
    }
    if (entry.message.status === 'accepting') {
      throw new PoolError(409, 'Đang gửi phản hồi nhận đơn này.');
    }

    const session = this.pool.getLiveSession(entry.message.botId);
    if (!session) {
      throw new PoolError(503, 'Bot của tin nhắn này hiện không online.');
    }

    const settings = this.filters.peek(ownerId);
    const text = (overrideText?.trim() || settings.replyText).trim();
    if (!text) {
      throw new PoolError(400, 'Chưa cấu hình nội dung câu trả lời nhận đơn.');
    }

    const hrStart = performance.now();
    entry.message.status = 'accepting';
    entry.message.replyMode = 'manual';
    entry.message.replyError = null;

    // Put encrypted POST frame onto the hot socket BEFORE any SSE serialization.
    const replyPromise = session.replyMessage(entry.target, text, true, false);
    const localMs = Number((performance.now() - hrStart).toFixed(2));
    await this.finalizeReply(entry, replyPromise, text, 'manual', hrStart, localMs);
    return entry.message;
  }

  private async finalizeReply(
    entry: StoredEntry,
    replyPromise: Promise<ReplyReceipt>,
    text: string,
    mode: 'manual' | 'auto',
    hrStart: number,
    localMs: number,
  ): Promise<void> {
    try {
      const receipt = await replyPromise;
      entry.message.status = 'accepted';
      entry.message.replyMode = mode;
      entry.message.replyTextUsed = text;
      entry.message.replyError = null;
      entry.message.replyLocalMs = localMs;
      entry.message.replyProtocol = receipt.protocol ?? null;
      entry.message.replyEdgeIp = receipt.edgeIp ?? null;
      entry.message.replyPingMs = typeof receipt.pingRttMs === 'number' ? receipt.pingRttMs : null;
      entry.message.replyReusedSocket = receipt.reusedSocket ?? null;
      entry.message.replyLatencyMs = Math.max(1, Math.round(performance.now() - hrStart));
      entry.message.repliedAt = Date.now();
    } catch (error) {
      entry.message.status = 'failed';
      entry.message.replyMode = mode;
      entry.message.replyLocalMs = localMs;
      entry.message.replyError =
        error instanceof Error && error.message ? error.message : 'Gửi phản hồi nhận đơn thất bại.';
    }
    this.emitUpdate(entry.message.ownerId, entry.message);
  }
}
