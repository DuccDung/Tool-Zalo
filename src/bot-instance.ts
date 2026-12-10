import { SessionStore, SessionStoreError } from './session-store.js';
import type {
  BotRecord,
  BotSnapshot,
  BotStatus,
  LoginHandle,
  LoginMode,
  MessageHandler,
  ZaloGateway,
  ZaloGroup,
  ZaloLiveSession,
} from './types.js';

export interface BotTiming {
  loginTimeoutMs: number;
  restoreTimeoutMs: number;
  connectTimeoutMs: number;
  wsRetryDelays: number[];
  restoreRetryBaseMs: number;
  restoreRetryMaxMs: number;
  cookieSaveIntervalMs: number;
}

const DEFAULT_TIMING: BotTiming = {
  loginTimeoutMs: 300_000,
  restoreTimeoutMs: 45_000,
  connectTimeoutMs: 20_000,
  wsRetryDelays: [2_000, 5_000, 10_000, 30_000],
  restoreRetryBaseMs: 3_000,
  restoreRetryMaxMs: 60_000,
  cookieSaveIntervalMs: 300_000,
};

const MANUAL_CLOSE_CODES = new Set([1000, 3000, 3003]);

export interface BotInstanceOptions {
  record: BotRecord;
  store: SessionStore;
  gateway: ZaloGateway;
  timing?: Partial<BotTiming>;
  validateAccount: (botId: string, accountId: string) => string | null;
  onStateChange: () => void;
  onMetaChange: () => void;
  getMessageHandler: () => MessageHandler | undefined;
}

export class BotInstance {
  readonly id: string;
  readonly createdAt: string;
  ownerId: string | null;
  accountId: string | null;
  displayName: string;
  autoStart: boolean;

  private status: BotStatus = 'idle';
  private statusText = 'Chưa kết nối';
  private warning: string | null = null;
  private needsManualLogin = false;
  private qr: Buffer | null = null;
  private qrVersion = 0;
  private updatedAt = new Date().toISOString();

  private generation = 0;
  private session: ZaloLiveSession | null = null;
  private loginHandle: LoginHandle | null = null;
  private wsRetryCount = 0;
  private restoreFailures = 0;
  private cachedGroups: ZaloGroup[] = [];
  private groupNames = new Map<string, string>();
  private loadingGroups = false;

  private loginTimer?: NodeJS.Timeout;
  private connectTimer?: NodeJS.Timeout;
  private wsRetryTimer?: NodeJS.Timeout;
  private restoreRetryTimer?: NodeJS.Timeout;
  private cookieSaveTimer?: NodeJS.Timeout;

  private readonly timing: BotTiming;
  private readonly store: SessionStore;
  private readonly gateway: ZaloGateway;
  private readonly validateAccount: (botId: string, accountId: string) => string | null;
  private readonly onStateChange: () => void;
  private readonly onMetaChange: () => void;
  private readonly getMessageHandler: () => MessageHandler | undefined;

  constructor(options: BotInstanceOptions) {
    this.id = options.record.id;
    this.createdAt = options.record.createdAt;
    this.ownerId = options.record.ownerId;
    this.accountId = options.record.accountId;
    this.displayName = options.record.displayName;
    this.autoStart = options.record.autoStart;
    this.store = options.store;
    this.gateway = options.gateway;
    this.timing = { ...DEFAULT_TIMING, ...options.timing };
    this.validateAccount = options.validateAccount;
    this.onStateChange = options.onStateChange;
    this.onMetaChange = options.onMetaChange;
    this.getMessageHandler = options.getMessageHandler;
  }

  toRecord(): BotRecord {
    return {
      id: this.id,
      ownerId: this.ownerId,
      accountId: this.accountId,
      displayName: this.displayName,
      autoStart: this.autoStart,
      createdAt: this.createdAt,
    };
  }

  snapshot(): BotSnapshot {
    return {
      id: this.id,
      ownerId: this.ownerId,
      accountId: this.accountId,
      displayName: this.displayName,
      status: this.status,
      statusText: this.statusText,
      autoStart: this.autoStart,
      hasSavedSession: this.store.hasSession(this.id),
      hasQr: this.qr !== null,
      qrVersion: this.qrVersion,
      groupCount: this.cachedGroups.length,
      warning: this.warning,
      needsManualLogin: this.needsManualLogin,
      updatedAt: this.updatedAt,
    };
  }

  groups(): ZaloGroup[] {
    return this.cachedGroups;
  }

  groupName(groupId: string): string {
    return this.groupNames.get(groupId) ?? `Nhóm ${groupId}`;
  }

  async refreshGroups(): Promise<ZaloGroup[]> {
    const session = this.session;
    if (!session || this.status !== 'online' || this.loadingGroups) {
      return this.cachedGroups;
    }
    const generation = this.generation;
    this.loadingGroups = true;
    try {
      const list = await session.listGroups();
      if (generation !== this.generation) return this.cachedGroups;
      this.cachedGroups = list;
      this.groupNames = new Map(list.map((g) => [g.id, g.name]));
      this.updatedAt = new Date().toISOString();
      this.onStateChange();
      return this.cachedGroups;
    } catch {
      return this.cachedGroups;
    } finally {
      if (generation === this.generation) {
        this.loadingGroups = false;
      }
    }
  }

  qrImage(): Buffer | null {
    return this.qr;
  }

  liveSession(): ZaloLiveSession | null {
    return this.status === 'online' ? this.session : null;
  }

  private setStatus(status: BotStatus, text: string): void {
    this.status = status;
    this.statusText = text;
    this.updatedAt = new Date().toISOString();
    this.onStateChange();
  }

  private clearTimers(): void {
    clearTimeout(this.loginTimer);
    clearTimeout(this.connectTimer);
    clearTimeout(this.wsRetryTimer);
    clearTimeout(this.restoreRetryTimer);
    clearInterval(this.cookieSaveTimer);
    this.loginTimer = undefined;
    this.connectTimer = undefined;
    this.wsRetryTimer = undefined;
    this.restoreRetryTimer = undefined;
    this.cookieSaveTimer = undefined;
  }

  private clearQr(): void {
    this.qr = null;
  }

  private saveLatestCookieBestEffort(): void {
    if (!this.session) return;
    try {
      this.store.saveSession(this.id, this.session.exportSession());
    } catch {
      this.warning = 'Không thể cập nhật tệp phiên Zalo mới nhất xuống đĩa.';
      this.updatedAt = new Date().toISOString();
      this.onStateChange();
    }
  }

  private async saveLatestCookieAsyncBestEffort(generation: number): Promise<void> {
    if (generation !== this.generation || this.status !== 'online' || !this.session) return;
    try {
      const exported = this.session.exportSession();
      await this.store.saveSessionAsync(this.id, exported);
    } catch {
      if (generation !== this.generation || this.status !== 'online') return;
      this.warning = 'Không thể cập nhật tệp phiên Zalo mới nhất xuống đĩa.';
      this.updatedAt = new Date().toISOString();
      this.onStateChange();
    }
  }

  private release(): void {
    this.generation++;
    this.clearTimers();
    this.loginHandle?.cancel();
    this.loginHandle = null;
    this.session?.stop();
    this.session = null;
    this.clearQr();
    this.wsRetryCount = 0;
    this.loadingGroups = false;
  }

  connect(mode: LoginMode = 'auto'): void {
    // Keep already-live or already-scanning QR flow intact unless forceQr is requested.
    if (mode !== 'qr') {
      if (this.status === 'online' || this.status === 'connecting' || this.status === 'reconnecting') {
        return;
      }
      if (this.status === 'qr' || this.status === 'scanned' || this.status === 'starting' || this.status === 'restoring') {
        return;
      }
    } else if (this.status === 'qr' || this.status === 'scanned') {
      return;
    }

    if (!this.autoStart) {
      this.autoStart = true;
      this.onMetaChange();
    }
    this.restoreFailures = 0;
    this.startFlow(mode);
  }

  private startFlow(mode: LoginMode): void {
    this.release();
    this.warning = null;
    this.needsManualLogin = false;

    const generation = this.generation;
    const shouldRestore = mode === 'restore' || (mode === 'auto' && this.store.hasSession(this.id));

    if (shouldRestore) {
      let saved;
      try {
        saved = this.store.readSession(this.id, this.accountId);
      } catch (error) {
        if (error instanceof SessionStoreError && error.kind === 'missing' && mode === 'auto') {
          this.startQrFlow(generation);
          return;
        }
        this.needsManualLogin = true;
        const message =
          error instanceof Error ? error.message : 'Không đọc được phiên đã lưu. Hãy quét QR đăng nhập lại.';
        this.setStatus('error', message);
        return;
      }

      this.setStatus('restoring', 'Đang khôi phục phiên Zalo đã lưu…');
      this.loginTimer = setTimeout(() => {
        if (generation !== this.generation) return;
        this.handleRestoreFailure('Khôi phục phiên quá thời gian. Sẽ tự thử lại…');
      }, this.timing.restoreTimeoutMs);
      this.loginTimer.unref();

      try {
        const handle = this.gateway.restore(saved);
        this.loginHandle = handle;
        void handle.result.then(
          (session) => this.onAuthenticated(session, generation, true),
          () => {
            if (generation !== this.generation) return;
            // Never delete saved session on generic SDK restore failures (may be transient network error).
            this.handleRestoreFailure(
              'Chưa khôi phục được phiên Zalo. Bot sẽ tự thử lại; bạn cũng có thể bấm Quét QR mới.',
            );
          },
        );
      } catch {
        this.handleRestoreFailure('Không thể bắt đầu khôi phục phiên Zalo. Sẽ tự thử lại…');
      }
      return;
    }

    this.startQrFlow(generation);
  }

  private startQrFlow(generation: number): void {
    this.setStatus('starting', 'Đang tạo mã QR đăng nhập Zalo…');
    this.loginTimer = setTimeout(() => {
      if (generation !== this.generation) return;
      this.release();
      this.needsManualLogin = true;
      this.setStatus('error', 'Hết thời gian quét mã QR. Bấm Quét QR để tạo mã mới.');
    }, this.timing.loginTimeoutMs);
    this.loginTimer.unref();

    try {
      const handle = this.gateway.loginQr({
        onQr: (pngBase64) => {
          if (generation !== this.generation) return;
          const clean = pngBase64.replace(/^data:image\/png;base64,/, '');
          this.qr = Buffer.from(clean, 'base64');
          this.qrVersion++;
          this.setStatus('qr', 'Mở Zalo trên điện thoại để quét mã QR');
        },
        onScanned: (name) => {
          if (generation !== this.generation) return;
          this.clearQr();
          if (name.trim()) {
            this.displayName = name.trim();
          }
          this.setStatus('scanned', 'Đã quét mã. Hãy bấm Xác nhận trên điện thoại.');
        },
        onExpired: () => {
          if (generation !== this.generation) return;
          this.clearQr();
          this.setStatus('starting', 'Mã QR đã hết hạn. Đang tạo mã mới…');
        },
      });
      this.loginHandle = handle;
      void handle.result.then(
        (session) => this.onAuthenticated(session, generation, false),
        (error: unknown) => {
          if (generation !== this.generation) return;
          this.release();
          this.needsManualLogin = true;
          const message =
            error instanceof Error && error.message
              ? error.message
              : 'Đăng nhập QR thất bại. Hãy kiểm tra mạng và thử lại.';
          this.setStatus('error', message);
        },
      );
    } catch {
      this.release();
      this.needsManualLogin = true;
      this.setStatus('error', 'Không thể khởi tạo phiên đăng nhập QR.');
    }
  }

  private handleRestoreFailure(message: string): void {
    this.release();
    this.needsManualLogin = false;
    this.restoreFailures++;
    const delayMs = Math.min(
      this.timing.restoreRetryMaxMs,
      this.timing.restoreRetryBaseMs * 2 ** Math.min(this.restoreFailures - 1, 5),
    );
    this.setStatus('error', `${message} (thử lại sau ${Math.ceil(delayMs / 1000)}s)`);
    if (this.autoStart) {
      const scheduledGen = this.generation;
      this.restoreRetryTimer = setTimeout(() => {
        if (scheduledGen !== this.generation || !this.autoStart) return;
        this.startFlow('restore');
      }, delayMs);
      this.restoreRetryTimer.unref();
    }
  }

  private onAuthenticated(session: ZaloLiveSession, generation: number, fromRestore: boolean): void {
    if (generation !== this.generation) {
      session.stop();
      return;
    }
    clearTimeout(this.loginTimer);
    this.loginTimer = undefined;
    this.loginHandle = null;
    this.clearQr();

    if (this.accountId && session.accountId !== this.accountId) {
      session.stop();
      this.release();
      this.needsManualLogin = true;
      this.setStatus(
        'error',
        'Tài khoản vừa quét khác với tài khoản đã gắn cho bot này. Hãy quét đúng tài khoản hoặc tạo bot mới.',
      );
      return;
    }

    const duplicateReason = this.validateAccount(this.id, session.accountId);
    if (duplicateReason) {
      session.stop();
      this.release();
      this.needsManualLogin = true;
      this.setStatus('error', duplicateReason);
      return;
    }

    const metaChanged =
      this.accountId !== session.accountId || this.displayName !== session.displayName;
    this.accountId = session.accountId;
    this.displayName = session.displayName;

    try {
      this.store.saveSession(this.id, session.exportSession());
    } catch (error) {
      session.stop();
      this.release();
      this.needsManualLogin = true;
      const message = error instanceof Error ? error.message : 'Không lưu được phiên Zalo.';
      this.setStatus('error', message);
      return;
    }

    if (metaChanged) {
      this.onMetaChange();
    }

    this.session = session;
    session.on({
      connected: () => {
        if (generation !== this.generation) return;
        clearTimeout(this.connectTimer);
        clearTimeout(this.wsRetryTimer);
        this.connectTimer = undefined;
        this.wsRetryTimer = undefined;
        this.wsRetryCount = 0;
        this.restoreFailures = 0;
        this.warning = null;
        this.needsManualLogin = false;
        this.setStatus('online', 'Đã kết nối Zalo · Sẵn sàng');
        this.startCookieRefreshLoop(generation);
        void this.refreshGroups();
      },
      closed: (code) => {
        if (generation !== this.generation) return;
        this.onSocketClosed(code, generation);
      },
      error: (err) => {
        if (generation !== this.generation) return;
        const detail = err instanceof Error ? err.message : String(err ?? 'unknown');
        console.error(`[bot:${this.id.slice(0, 8)}] Zalo session error:`, detail);
        this.warning = 'Kết nối Zalo vừa gặp lỗi tạm thời.';
        this.updatedAt = new Date().toISOString();
        this.onStateChange();
      },
      message: (incoming) => {
        if (generation !== this.generation || this.status !== 'online' || !this.session) return;
        const handler = this.getMessageHandler();
        if (!handler) return;
        try {
          const maybePromise = handler(
            {
              ...incoming,
              ownerId: this.ownerId,
              botId: this.id,
              botAccountId: session.accountId,
            },
            session,
          );
          if (maybePromise && typeof (maybePromise as Promise<void>).catch === 'function') {
            (maybePromise as Promise<void>).catch(() => {
              // Isolate async per-message handler errors so listener never crashes.
            });
          }
        } catch {
          // Isolate sync per-message handler errors so listener never crashes.
        }
      },
    });

    this.startListener(generation, false, fromRestore);
  }

  private startCookieRefreshLoop(generation: number): void {
    clearInterval(this.cookieSaveTimer);
    this.cookieSaveTimer = setInterval(() => {
      if (generation !== this.generation || this.status !== 'online') return;
      void this.saveLatestCookieAsyncBestEffort(generation);
    }, this.timing.cookieSaveIntervalMs);
    this.cookieSaveTimer.unref();
  }

  private startListener(generation: number, isRetry: boolean, fromRestore = false): void {
    if (!this.session || generation !== this.generation) return;
    this.setStatus(
      isRetry ? 'reconnecting' : 'connecting',
      isRetry
        ? 'Đang kết nối lại nhận tin Zalo…'
        : fromRestore
          ? 'Đã khôi phục phiên. Đang mở kết nối nhận tin…'
          : 'Đã đăng nhập. Đang mở kết nối nhận tin…',
    );
    clearTimeout(this.connectTimer);
    this.connectTimer = setTimeout(() => {
      if (generation !== this.generation) return;
      this.handleRestoreFailure('Mở kết nối nhận tin quá thời gian.');
    }, this.timing.connectTimeoutMs);
    this.connectTimer.unref();
    try {
      this.session.start();
    } catch {
      this.onSocketClosed(1006, generation);
    }
  }

  private onSocketClosed(code: number, generation: number): void {
    clearTimeout(this.connectTimer);
    clearTimeout(this.wsRetryTimer);
    clearInterval(this.cookieSaveTimer);
    this.connectTimer = undefined;
    this.wsRetryTimer = undefined;
    this.cookieSaveTimer = undefined;

    if (MANUAL_CLOSE_CODES.has(code)) {
      this.release();
      this.needsManualLogin = true;
      const reason =
        code === 3000
          ? 'Tài khoản vừa đăng nhập Zalo Web ở nơi khác. Hãy đóng phiên đó rồi quét QR đăng nhập lại.'
          : 'Phiên Zalo đã bị đóng. Hãy quét QR để đăng nhập lại.';
      this.setStatus('error', reason);
      return;
    }

    const delayMs = this.timing.wsRetryDelays[this.wsRetryCount++];
    if (delayMs === undefined) {
      this.handleRestoreFailure('Mất kết nối nhận tin Zalo nhiều lần.');
      return;
    }

    this.setStatus('reconnecting', `Mất kết nối. Đang thử lại sau ${Math.ceil(delayMs / 1000)}s…`);
    this.wsRetryTimer = setTimeout(() => {
      if (generation !== this.generation) return;
      this.startListener(generation, true);
    }, delayMs);
    this.wsRetryTimer.unref();
  }

  stop(): void {
    if (this.status === 'online') {
      this.saveLatestCookieBestEffort();
    }
    const changedAutoStart = this.autoStart;
    this.autoStart = false;
    this.release();
    this.warning = null;
    this.needsManualLogin = false;
    if (changedAutoStart) {
      this.onMetaChange();
    }
    this.setStatus('idle', 'Đã ngắt kết nối');
  }

  shutdown(): void {
    if (this.status === 'online') {
      this.saveLatestCookieBestEffort();
    }
    this.release();
    this.status = 'idle';
    this.statusText = 'Đã dừng tiến trình';
  }
}
