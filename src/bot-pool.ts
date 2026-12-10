import { randomUUID } from 'node:crypto';
import { BotInstance, type BotTiming } from './bot-instance.js';
import { SessionStore } from './session-store.js';
import type { BotRecord, BotSnapshot, MessageHandler, ZaloGateway, ZaloGroup, ZaloLiveSession } from './types.js';

export class PoolError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'PoolError';
  }
}

export interface BotPoolOptions {
  store: SessionStore;
  gateway: ZaloGateway;
  maxBots?: number;
  timing?: Partial<BotTiming>;
}

export class BotPool {
  private readonly bots = new Map<string, BotInstance>();
  private readonly managedAccountIds = new Set<string>();
  private readonly listeners = new Set<(snapshots: BotSnapshot[]) => void>();
  private readonly store: SessionStore;
  private readonly gateway: ZaloGateway;
  private readonly maxBots: number;
  private readonly timing?: Partial<BotTiming>;
  private messageHandler?: MessageHandler;
  private closing = false;

  constructor(options: BotPoolOptions) {
    this.store = options.store;
    this.gateway = options.gateway;
    this.maxBots = options.maxBots ?? 8;
    this.timing = options.timing;

    for (const record of this.store.loadBots()) {
      this.bots.set(record.id, this.createInstance(record));
    }
    this.rebuildManagedAccounts();
  }

  private rebuildManagedAccounts(): void {
    this.managedAccountIds.clear();
    for (const bot of this.bots.values()) {
      if (bot.accountId) {
        this.managedAccountIds.add(bot.accountId);
      }
    }
  }

  private createInstance(record: BotRecord): BotInstance {
    return new BotInstance({
      record,
      store: this.store,
      gateway: this.gateway,
      timing: this.timing,
      validateAccount: (botId, accountId) => this.validateAccount(botId, accountId),
      onStateChange: () => this.emitChange(),
      onMetaChange: () => this.persistMeta(),
      getMessageHandler: () => this.messageHandler,
    });
  }

  private validateAccount(botId: string, accountId: string): string | null {
    for (const other of this.bots.values()) {
      if (other.id !== botId && other.accountId === accountId) {
        return 'Tài khoản Zalo này đã được đăng nhập ở một bot khác trên hệ thống. Không thể đăng nhập trùng.';
      }
    }
    return null;
  }

  private persistMeta(): void {
    this.rebuildManagedAccounts();
    const records = [...this.bots.values()].map((bot) => bot.toRecord());
    this.store.saveBots(records);
  }

  private emitChange(): void {
    if (this.listeners.size === 0) return;
    const snapshots = this.list();
    for (const listener of this.listeners) {
      try {
        listener(snapshots);
      } catch {
        // Isolate subscriber errors.
      }
    }
  }

  subscribe(listener: (snapshots: BotSnapshot[]) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  onMessage(handler: MessageHandler): void {
    this.messageHandler = handler;
  }

  isManagedAccount(accountId: string): boolean {
    return this.managedAccountIds.has(accountId);
  }

  getLiveSession(botId: string): ZaloLiveSession | null {
    return this.bots.get(botId)?.liveSession() ?? null;
  }

  groupName(botId: string, groupId: string): string {
    return this.bots.get(botId)?.groupName(groupId) ?? `Nhóm ${groupId}`;
  }

  listGroups(ownerId: string): ZaloGroup[] {
    const merged = new Map<string, ZaloGroup>();
    for (const bot of this.bots.values()) {
      if (bot.ownerId !== ownerId) continue;
      for (const group of bot.groups()) {
        if (!merged.has(group.id)) merged.set(group.id, group);
      }
    }
    return [...merged.values()].sort((a, b) => a.name.localeCompare(b.name, 'vi'));
  }

  async refreshGroups(ownerId: string): Promise<ZaloGroup[]> {
    const targets = [...this.bots.values()].filter((bot) => bot.ownerId === ownerId);
    await Promise.allSettled(targets.map((bot) => bot.refreshGroups()));
    return this.listGroups(ownerId);
  }

  start(): void {
    for (const bot of this.bots.values()) {
      if (bot.autoStart && this.store.hasSession(bot.id)) {
        bot.connect('restore');
      }
    }
  }

  list(ownerId?: string): BotSnapshot[] {
    const all = [...this.bots.values()];
    const filtered = ownerId === undefined ? all : all.filter((bot) => bot.ownerId === ownerId);
    return filtered.map((bot) => bot.snapshot());
  }

  claimUnownedBots(ownerId: string): number {
    let claimed = 0;
    for (const bot of this.bots.values()) {
      if (bot.ownerId === null) {
        bot.ownerId = ownerId;
        claimed++;
      }
    }
    if (claimed > 0) {
      this.persistMeta();
      this.emitChange();
    }
    return claimed;
  }

  private requireBot(id: string, ownerId?: string): BotInstance {
    const bot = this.bots.get(id);
    if (!bot || (ownerId !== undefined && bot.ownerId !== ownerId)) {
      throw new PoolError(404, 'Không tìm thấy bot này.');
    }
    return bot;
  }

  get(id: string, ownerId?: string): BotSnapshot {
    return this.requireBot(id, ownerId).snapshot();
  }

  qr(id: string, ownerId?: string): Buffer {
    const image = this.requireBot(id, ownerId).qrImage();
    if (!image) throw new PoolError(404, 'Bot hiện không có mã QR đang chờ quét.');
    return image;
  }

  createAndLogin(ownerId: string | null = null): BotSnapshot {
    if (this.closing) throw new PoolError(503, 'Hệ thống đang dừng.');

    // Reuse an existing unassigned slot belonging to this user.
    for (const existing of this.bots.values()) {
      if (existing.ownerId === ownerId && existing.accountId === null) {
        const snap = existing.snapshot();
        if (snap.status === 'qr' || snap.status === 'scanned' || snap.status === 'starting') {
          return snap;
        }
        existing.connect('qr');
        return existing.snapshot();
      }
    }

    if (this.bots.size >= this.maxBots) {
      throw new PoolError(409, `Đã đạt giới hạn tối đa ${this.maxBots} bot trên hệ thống.`);
    }

    const userBotCount = [...this.bots.values()].filter((b) => b.ownerId === ownerId).length;
    const record: BotRecord = {
      id: randomUUID(),
      ownerId,
      accountId: null,
      displayName: `Bot #${userBotCount + 1}`,
      autoStart: true,
      createdAt: new Date().toISOString(),
    };
    const instance = this.createInstance(record);
    this.bots.set(record.id, instance);
    this.persistMeta();
    instance.connect('qr');
    return instance.snapshot();
  }

  connect(id: string, forceQr = false, ownerId?: string): BotSnapshot {
    if (this.closing) throw new PoolError(503, 'Hệ thống đang dừng.');
    const bot = this.requireBot(id, ownerId);
    bot.connect(forceQr ? 'qr' : 'auto');
    return bot.snapshot();
  }

  stop(id: string, ownerId?: string): BotSnapshot {
    const bot = this.requireBot(id, ownerId);
    bot.stop();
    return bot.snapshot();
  }

  remove(id: string, ownerId?: string): void {
    const bot = this.requireBot(id, ownerId);
    bot.stop();
    this.bots.delete(id);
    this.store.deleteSession(id);
    this.persistMeta();
    this.emitChange();
  }

  shutdown(): void {
    this.closing = true;
    for (const bot of this.bots.values()) {
      bot.shutdown();
    }
    this.listeners.clear();
  }
}
